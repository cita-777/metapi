import { collectModelPages } from './modelPages.js';
import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { fetch } from 'undici';
import { collectKeyPages, readPanelKeyId } from './keyPagination.js';
import { asRecord, asRecordOrEmpty, asTrimmedString, isNonNullObject, isRecord, parseJsonSafe } from '../../shared/values.js';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { parseFiniteNumber, parsePositiveInteger } from '../../shared/numbers.js';
import { parseTimestampOrIsoDateTime } from '../../shared/dateTime.js';
import {
  DEFAULT_API_TOKEN_NAME,
  requireBalanceNumber,
  ApiTokenInfo,
  type ApiTokenListObserver,
  type CreateApiTokenResult,
  panelTokenReceipt,
  unconfirmedTokenCreation,
  selectApiTokenKey,
  BasePlatformAdapter,
  type TokenVerifyResult,
  type TokenVerificationOptions,
  BalanceInfo,
  CreateApiTokenOptions,
  LoginResult,
  SubscriptionPlanSummary,
  SubscriptionSummary,
  type SiteAnnouncement,
  UserInfo,
} from './base.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { sub2ApiPrimaryUrlCandidates } from '../sub2apiPrimaryUrl.js';
import {
  buildEndpointModelContextLengthScope,
  extractContextLengthsFromPayload,
  setModelContextLengths,
} from '../modelContextLengthCache.js';

type Sub2ApiKey = ApiTokenInfo & { id: number };
type Sub2ApiUser = { id: number; username: string; email: string; balance: unknown };
const KEYS_PAGE_SIZE = 100;

type Sub2ApiLoginSession = {
  accessToken: string;
  refreshToken?: string;
  tokenExpiresAt?: number;
  platformUserId?: number;
  displayName?: string;
};

type Sub2ApiFailure = {
  status?: number;
  code?: string;
  message: string;
};

/** Split the `HTTP <status>: <body>` error thrown by `fetchJson` into fields. */
function parseSub2ApiVerificationFailure(error: unknown): Sub2ApiFailure {
  const rawMessage = error instanceof Error
    ? error.message
    : typeof error === 'string'
      ? error
      : '';
  const httpMatch = rawMessage.match(/^HTTP\s+(\d+):\s*([\s\S]*)$/i);
  const status = httpMatch ? Number.parseInt(httpMatch[1] || '', 10) : undefined;
  const bodyText = httpMatch?.[2]?.trim() || '';

  const payload = asRecord(parseJsonSafe(bodyText));

  const reason = typeof payload?.reason === 'string' && payload.reason.trim()
    ? payload.reason.trim()
    : typeof payload?.code === 'string' && payload.code.trim()
      ? payload.code.trim()
      : undefined;
  const message = typeof payload?.message === 'string'
    ? payload.message.trim()
    : bodyText && !payload
      ? bodyText.slice(0, 240)
      : '';

  return {
    ...(Number.isFinite(status) ? { status } : {}),
    ...(reason ? { code: reason } : {}),
    message: message || rawMessage.trim(),
  };
}

// 不同列表接口的字段优先级不同，空列表也是有效结果。
function readItems(payload: unknown, ...fields: string[]): unknown[] {
  if (Array.isArray(payload)) return payload;
  if (!isRecord(payload)) return [];
  for (const field of fields) {
    const value = payload[field];
    if (Array.isArray(value)) return value;
  }
  return [];
}

export class Sub2ApiAdapter extends BasePlatformAdapter {
  readonly platformName = 'sub2api';
  protected override checkinUnsupportedMessage = 'Sub2API 不支持签到';
  override readonly supportsCheckinPresets = true;

  private roundCurrency(value: number): number {
    return Math.round(value * 1_000_000) / 1_000_000;
  }

  private parseNonNegativeInteger(raw: unknown): number | undefined {
    if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) return Math.trunc(raw);
    if (typeof raw === 'string') {
      const parsed = Number.parseInt(raw.trim(), 10);
      if (!Number.isNaN(parsed) && parsed >= 0) return parsed;
    }
    return undefined;
  }

  private parseNonNegativeNumber(raw: unknown): number | undefined {
    if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
      return this.roundCurrency(raw);
    }
    if (typeof raw === 'string') {
      const parsed = Number(raw.trim());
      if (Number.isFinite(parsed) && parsed >= 0) {
        return this.roundCurrency(parsed);
      }
    }
    return undefined;
  }

  private parseSubscriptionItem(item: unknown): SubscriptionPlanSummary | null {
    if (!isRecord(item)) return null;
    const group = asRecord(item.group);
    const normalized: SubscriptionPlanSummary = {};

    const id = parsePositiveInteger(item.id);
    if (id) normalized.id = id;

    const groupId = parsePositiveInteger(item.group_id ?? item.groupId ?? group?.id);
    if (groupId) normalized.groupId = groupId;

    const groupNameCandidates = [
      item.group_name,
      item.groupName,
      item.name,
      item.title,
      group?.name,
      group?.title,
    ];
    for (const candidate of groupNameCandidates) {
      if (typeof candidate !== 'string') continue;
      const trimmed = candidate.trim();
      if (!trimmed) continue;
      normalized.groupName = trimmed;
      break;
    }

    if (typeof item.status === 'string' && item.status.trim()) {
      normalized.status = item.status.trim();
    }

    const expiresAt = parseTimestampOrIsoDateTime(
      item.expires_at
      ?? item.expiresAt
      ?? item.expired_at
      ?? item.expiredAt
      ?? item.end_at
      ?? item.endAt
      ?? item.end_time
      ?? item.endTime
      ?? item.current_period_end
      ?? item.currentPeriodEnd,
    );
    if (expiresAt) normalized.expiresAt = expiresAt;

    const dailyUsedUsd = this.parseNonNegativeNumber(item.daily_used_usd ?? item.dailyUsedUsd);
    if (dailyUsedUsd !== undefined) normalized.dailyUsedUsd = dailyUsedUsd;

    const dailyLimitUsd = this.parseNonNegativeNumber(item.daily_limit_usd ?? item.dailyLimitUsd);
    if (dailyLimitUsd !== undefined) normalized.dailyLimitUsd = dailyLimitUsd;

    const weeklyUsedUsd = this.parseNonNegativeNumber(item.weekly_used_usd ?? item.weeklyUsedUsd);
    if (weeklyUsedUsd !== undefined) normalized.weeklyUsedUsd = weeklyUsedUsd;

    const weeklyLimitUsd = this.parseNonNegativeNumber(item.weekly_limit_usd ?? item.weeklyLimitUsd);
    if (weeklyLimitUsd !== undefined) normalized.weeklyLimitUsd = weeklyLimitUsd;

    const monthlyUsedUsd = this.parseNonNegativeNumber(
      item.monthly_used_usd
      ?? item.monthlyUsedUsd
      ?? item.used_usd
      ?? item.usedUsd
      ?? item.total_used_usd
      ?? item.totalUsedUsd,
    );
    if (monthlyUsedUsd !== undefined) normalized.monthlyUsedUsd = monthlyUsedUsd;

    const monthlyLimitUsd = this.parseNonNegativeNumber(
      item.monthly_limit_usd
      ?? item.monthlyLimitUsd
      ?? item.limit_usd
      ?? item.limitUsd
      ?? item.total_limit_usd
      ?? item.totalLimitUsd,
    );
    if (monthlyLimitUsd !== undefined) normalized.monthlyLimitUsd = monthlyLimitUsd;

    return Object.keys(normalized).length > 0 ? normalized : null;
  }

  private buildSubscriptionSummary(payload: unknown): SubscriptionSummary {
    const body = asRecordOrEmpty(payload);
    const subscriptions = readItems(payload, 'subscriptions', 'items', 'list', 'data')
      .map((item) => this.parseSubscriptionItem(item))
      .filter((item) => item !== null);
    const activeCount = this.parseNonNegativeInteger(body.active_count ?? body.activeCount);
    const totalUsedUsd = this.parseNonNegativeNumber(body.total_used_usd ?? body.totalUsedUsd);
    const inferredUsedUsd = subscriptions.reduce((sum, item) => sum + (item.monthlyUsedUsd || 0), 0);

    return {
      activeCount: activeCount ?? subscriptions.length,
      totalUsedUsd: totalUsedUsd ?? this.roundCurrency(inferredUsedUsd),
      subscriptions,
    };
  }

  private async fetchSubscriptionSummary(baseUrl: string, accessToken: string): Promise<SubscriptionSummary | undefined> {
    const headers = this.buildAuthHeader(accessToken);
    for (const endpoint of ['/api/v1/subscriptions/summary', '/api/v1/subscriptions/active']) {
      try {
        const res = await this.fetchJson(baseUrl + endpoint, { headers });
        return this.buildSubscriptionSummary(this.parseSub2ApiEnvelope(res, endpoint));
      } catch {
        // 部分部署只有 active，两个端点都不可用时保留未知状态。
      }
    }
    return undefined;
  }

  private stripBearerPrefix(value?: string | null): string {
    const trimmed = (value || '').trim();
    if (!trimmed) return '';
    return trimmed.replace(/^bearer\s+/i, '').trim();
  }

  private normalizeTokenKeyForCompare(value?: string | null): string {
    return this.stripBearerPrefix(value);
  }

  private buildAuthHeader(accessToken: string): Record<string, string> {
    const normalized = this.stripBearerPrefix(accessToken);
    return { Authorization: `Bearer ${normalized}` };
  }

  private parseKey(item: unknown): Sub2ApiKey {
    if (!isRecord(item)) throw new Error('Sub2API 令牌列表包含无效条目');
    const id = readPanelKeyId(item.id);
    const key = asTrimmedString(item.key);
    if (!id || !key) {
      throw new Error('Sub2API 令牌列表缺少有效的编号或 Key');
    }
    const groupId = parsePositiveInteger(item.group_id ?? item.groupId);
    const tokenGroup = groupId ? String(groupId) : asTrimmedString(item.group_name) || asTrimmedString(item.group);
    const status = typeof item.status === 'string' ? item.status.trim().toLowerCase() : item.status;
    const validStatus = status == null || status === true || status === 1
      || (typeof status === 'string' && ['', 'active', 'enabled', 'true', '1', 'on'].includes(status));
    const expires = item.expires_at ?? item.expiresAt;
    const expiresAt = expires && expires !== -1 && expires !== '-1' ? parseTimestampOrIsoDateTime(expires) : undefined;
    const quota = parseFiniteNumber(item.quota);
    const used = parseFiniteNumber(item.quota_used ?? item.quotaUsed);
    const unavailableReason = status === 'expired' || (expiresAt && Date.parse(expiresAt) <= Date.now())
      ? 'expired'
      : status === 'quota_exhausted' || (quota !== undefined && quota > 0 && used !== undefined && used >= quota)
        ? 'quota_exhausted'
        : undefined;
    return {
      id,
      key,
      name: asTrimmedString(item.name) || `token-${id}`,
      enabled: validStatus && !unavailableReason,
      ...(!unavailableReason && (status == null || status === '') ? { availabilityInferred: true } : {}),
      ...(unavailableReason ? { unavailableReason } : {}),
      ...(tokenGroup ? { tokenGroup } : {}),
    };
  }

  private parseGroupItems(payload: unknown): string[] {
    const source = asRecord(payload)?.data ?? payload;
    const rawItems = readItems(source, 'items', 'list', 'groups', 'data');
    const groups = new Set<string>();
    for (const item of rawItems) {
      if (typeof item === 'number' && Number.isFinite(item) && item > 0) {
        groups.add(String(Math.trunc(item)));
      } else if (typeof item === 'string') {
        if (item.trim()) groups.add(item.trim());
      } else if (isRecord(item)) {
        const id = [item.group_id, item.groupId, item.id, item.value]
          .map(value => Number.parseInt(String(value), 10))
          .find(value => Number.isFinite(value) && value > 0);
        const group = id ? String(id) : this.readEnvelopeString(item, ['name', 'group_name', 'groupName', 'title', 'label', 'code']);
        if (group) groups.add(group);
      }
    }
    return [...groups];
  }

  private async listGroups(baseUrl: string, accessToken: string): Promise<string[]> {
    const endpoints = [
      '/api/v1/groups/available',
      '/api/v1/groups?page=1&page_size=100',
      '/api/v1/groups',
      '/api/v1/group?page=1&page_size=100',
      '/api/v1/group',
    ];

    const headers = this.buildAuthHeader(accessToken);
    for (const endpoint of endpoints) {
      try {
        const res = await this.fetchJson(baseUrl + endpoint, { headers });
        const data = isRecord(res) && typeof res.code === 'number'
          ? this.parseSub2ApiEnvelope(res, endpoint)
          : res;
        const groups = this.parseGroupItems(data);
        if (groups.length > 0) return groups;
      } catch {}
    }

    return [];
  }

  private async inferGroupsFromKeys(baseUrl: string, accessToken: string): Promise<string[]> {
    const keys: ApiTokenInfo[] = await this.getApiTokens(baseUrl, accessToken).catch(() => []);
    return [...new Set(keys.flatMap(({ tokenGroup }) => tokenGroup ? [tokenGroup] : []))];
  }

  private extractModelIds(payload: unknown): string[] {
    const source = asRecord(payload)?.data ?? payload;
    const models = new Set<string>();
    for (const item of readItems(source, 'items', 'models')) {
      const record = asRecord(item);
      const value = typeof item === 'string' ? item : record?.id ?? record?.name;
      const id = String(value || '').trim().replace(/^models\//i, '');
      if (id) models.add(id);
    }
    return [...models];
  }

  private resolveModelEndpoints(baseUrl: string): string[] {
    const normalizedBase = stripTrailingSlashes(baseUrl);
    if (!normalizedBase) return [];
    if (/\/models$/i.test(normalizedBase)) return [normalizedBase];
    if (/\/antigravity$/i.test(normalizedBase)) {
      return [
        `${normalizedBase}/v1/models`,
        `${normalizedBase}/v1beta/models`,
      ];
    }
    // A version suffix can be an API root or part of the deployment path.
    const isVersioned = /\/(?:antigravity\/)?v\d+(?:\.\d+)?(?:beta)?$/i.test(normalizedBase);
    return [
      ...(isVersioned ? [`${normalizedBase}/models`] : []),
      `${normalizedBase}/v1/models`,
      `${normalizedBase}/api/v1/models`,
      `${normalizedBase}/v1beta/models`,
      `${normalizedBase}/antigravity/v1beta/models`,
    ];
  }

  private resolveManagementBaseUrl(baseUrl: string): string {
    let normalizedBase = stripTrailingSlashes(baseUrl);
    if (!normalizedBase) return normalizedBase;

    const suffixes = [
      '/models',
      '/antigravity',
      '/antigravity/v1beta',
      '/antigravity/v1',
      '/api/v1',
      '/v1beta',
      '/v1',
    ];

    let changed = true;
    while (changed) {
      changed = false;
      for (const suffix of suffixes) {
        if (!normalizedBase.toLowerCase().endsWith(suffix)) continue;
        const trimmed = stripTrailingSlashes(normalizedBase.slice(0, -suffix.length));
        if (!trimmed || trimmed === normalizedBase) continue;
        normalizedBase = trimmed;
        changed = true;
        break;
      }
    }

    return normalizedBase;
  }

  private async listApiKeys(baseUrl: string, accessToken: string, target?: string) {
    const headers = this.buildAuthHeader(accessToken);
    let path = '/api/v1/keys';
    const { items, completeInOnePage } = await collectKeyPages<Sub2ApiKey>({
      firstPage: 1,
      pageSize: KEYS_PAGE_SIZE,
      identity: (item) => item.id,
      stopAt: target ? (item) => this.normalizeTokenKeyForCompare(item.key) === target : undefined,
      read: async (page) => {
        const query = `?page=${page}&page_size=${KEYS_PAGE_SIZE}`;
        const fetchPage = () => this.fetchJson<unknown>(baseUrl + path + query, { headers });
        const response = await fetchPage().catch((error: unknown) => {
          // 只在首次确认主路径不可用时切换。不能把读取失败、授权失败或后续页中断当成没有记录。
          const { status } = parseSub2ApiVerificationFailure(error);
          if (page !== 1 || (status !== 404 && status !== 405)) throw error;
          path = '/api/v1/api-keys';
          return fetchPage();
        });
        const data = this.parseSub2ApiEnvelope(response, path);
        const body = isRecord(data) ? data : {};
        const rows = Array.isArray(data) ? data : body.items ?? body.list ?? body.data;
        if (!Array.isArray(rows)) throw new Error('Sub2API 未返回有效的令牌列表');
        const meta = { ...(isRecord(response) ? response : {}), ...body };
        return {
          items: rows.map((row) => this.parseKey(row)),
          page: meta.page, pages: meta.pages, pageSize: meta.page_size, total: meta.total,
          totalIsLowerBound: meta.total_is_lower_bound === true,
        };
      },
    });
    return { items, path, canConfirmAbsence: completeInOnePage && !items.some((item) => isMaskedTokenValue(item.key)) };
  }

  private async fetchModelsByToken(baseUrl: string, token: string, contextSourceScope?: string): Promise<string[]> {
    const authToken = this.normalizeTokenKeyForCompare(token);
    if (!authToken) return [];

    for (const url of this.resolveModelEndpoints(baseUrl)) {
      try {
        const read = (endpoint: string) => this.fetchJson<unknown>(endpoint, {
          headers: { Authorization: `Bearer ${authToken}` },
        });
        const first = await read(url);
        const cursor = isRecord(first) && Array.isArray(first.models) ? 'pageToken' : 'after';
        const res = await collectModelPages(url, first, cursor, read);
        setModelContextLengths(
          extractContextLengthsFromPayload(res),
          contextSourceScope || buildEndpointModelContextLengthScope(baseUrl),
        );
        const models = this.extractModelIds(res);
        if (models.length > 0) return models;
      } catch {}
    }

    return [];
  }

  private resolveExpiresInDays(expiredTime?: number): number | undefined {
    if (!Number.isFinite(expiredTime)) return undefined;
    const raw = Math.trunc(expiredTime as number);
    if (raw <= 0) return undefined;
    const expiresAtMs = raw > 10_000_000_000 ? raw : raw * 1000;
    const deltaMs = expiresAtMs - Date.now();
    const days = Math.max(1, Math.ceil(deltaMs / (24 * 60 * 60 * 1000)));
    return Number.isFinite(days) ? Math.min(days, 3650) : undefined;
  }

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName || !!await this.detectPrimaryUrl(url);
  }

  async detectPrimaryUrl(url: string): Promise<string | undefined> {
    return this.probePrimaryUrls(sub2ApiPrimaryUrlCandidates(url));
  }

  async resolvePrimaryUrl(url: string, { preserveVersionPrefix = false } = {}): Promise<string> {
    const candidates = sub2ApiPrimaryUrlCandidates(url);
    const [normalized, deployment] = candidates;
    if (preserveVersionPrefix) return deployment;
    if (normalized === deployment) return normalized;
    // A bare version segment is ambiguous. Recheck on save rather than trusting
    // a client-supplied deployment prefix or stripping a verified installation.
    return await this.probePrimaryUrls(candidates) ?? normalized;
  }

  private async probePrimaryUrls(candidates: [string, string]): Promise<string | undefined> {
    const signal = AbortSignal.timeout(5000);
    const bases = [...new Set(candidates)].filter(Boolean);
    const matches = await Promise.all(bases.map((base) => this.probePrimaryUrl(base, signal)));
    return bases.find((_, index) => matches[index]);
  }

  private async probePrimaryUrl(base: string, signal: AbortSignal): Promise<boolean> {
    const probeEndpoint = async (path: string) => {
      try {
        return await fetch(`${base}${path}`, {
          method: 'GET',
          // Redirected responses are not evidence for the requested deployment base.
          redirect: 'manual',
          signal,
        });
      } catch {
        return null;
      }
    };

    const matchSub2ApiErrorEnvelope = async (res: Awaited<ReturnType<typeof probeEndpoint>>): Promise<boolean> => {
      if (!res) return false;
      const contentType = res.headers.get('content-type') || '';
      if (!contentType.toLowerCase().includes('application/json') || (res.status >= 300 && res.status < 400)) {
        await res.body?.cancel().catch(() => {});
        return false;
      }
      const body = await res.json().catch(() => null);
      if (!isRecord(body)) return false;
      const rawCode = body.code;
      const code = typeof rawCode === 'string' ? rawCode.trim().toUpperCase() : '';
      const message = typeof body.message === 'string' ? body.message.trim().toLowerCase() : '';

      if (code === 'UNAUTHORIZED' || code === 'API_KEY_REQUIRED') return true;
      if (
        message.includes('authorization header is required')
        || message.includes('api key is required')
      ) {
        return true;
      }

      // Some Sub2API variants return numeric success envelope for authorized calls.
      if (typeof rawCode === 'number' && rawCode === 0) {
        return Object.prototype.hasOwnProperty.call(body, 'data');
      }

      return false;
    };

    const authProbe = await probeEndpoint('/api/v1/auth/me');
    if (await matchSub2ApiErrorEnvelope(authProbe)) return true;

    const modelsProbe = await probeEndpoint('/v1/models');
    if (await matchSub2ApiErrorEnvelope(modelsProbe)) return true;

    // Last fallback: many Sub2API UIs expose an identifying title on root.
    const rootProbe = await probeEndpoint('/');
    if (!rootProbe) return false;
    const rootType = rootProbe.headers.get('content-type') || '';
    if (!rootProbe.ok || !rootType.toLowerCase().includes('text/html')) {
      await rootProbe.body?.cancel().catch(() => {});
      return false;
    }
    const rootText = await rootProbe.text().catch(() => '');
    return /<title[^>]*>\s*sub2api\b/i.test(rootText);
  }

  /**
   * Parse the Sub2API { code, message, data } envelope.
   * code === 0 means success; anything else is an error.
   */
  private parseSub2ApiEnvelope(body: unknown, endpoint: string): unknown {
    if (!isNonNullObject(body)) {
      throw new Error(`接口 ${endpoint} 返回了无效响应`);
    }
    if (typeof body.code !== 'number') {
      throw new Error(`接口 ${endpoint} 返回的响应格式无效`);
    }
    if (body.code !== 0) {
      const message = typeof body.message === 'string' && body.message.trim()
        ? body.message.trim()
        : `接口 ${endpoint} 返回错误码 ${body.code}`;
      throw new Error(message);
    }
    if (body.data === undefined) {
      throw new Error(`接口 ${endpoint} 的响应缺少数据`);
    }
    return body.data;
  }

  /**
   * Extract display name: prefer username, fall back to email local part.
   */
  private getDisplayName(username?: string, email?: string): string {
    const name = (username || '').trim();
    if (name) return name;
    const mail = (email || '').trim();
    if (!mail) return '';
    const atIndex = mail.indexOf('@');
    return atIndex > 0 ? mail.slice(0, atIndex) : mail;
  }

  /**
   * Fetch user data from /api/v1/auth/me.
   */
  private async fetchAuthMe(baseUrl: string, accessToken: string): Promise<Sub2ApiUser> {
    const endpoint = '/api/v1/auth/me';
    const res = await this.fetchJson(`${baseUrl}${endpoint}`, {
      headers: this.buildAuthHeader(accessToken),
    });
    const data = asRecordOrEmpty(this.parseSub2ApiEnvelope(res, endpoint));
    const id = typeof data.id === 'number' ? data.id
      : typeof data.id === 'string' ? Number.parseInt(data.id, 10)
      : NaN;
    if (!Number.isFinite(id) || id <= 0) {
      throw new Error(`接口 ${endpoint} 返回的用户 ID 无效`);
    }

    return {
      id,
      username: typeof data.username === 'string' ? data.username : '',
      email: typeof data.email === 'string' ? data.email : '',
      balance: data.balance,
    };
  }

  private usdToQuota(balanceUsd: number): number {
    return Math.round(Math.max(0, balanceUsd) * 500000);
  }

  // --- Login: email + password (JWT session) ---
  //
  // Sub2API exposes `POST /api/v1/auth/login` (JSON: Email + Password) and
  // answers `{ code: 0, data: { access_token, refresh_token, expires_in, user } }`.
  // Login used to be hard-coded as unsupported, which forced users to log in
  // through a browser and copy the session by hand; the refresh token issued
  // here lets the caller renew the session automatically.
  override async login(
    baseUrl: string,
    username: string,
    password: string,
  ): Promise<LoginResult> {
    const identifier = username.trim();
    if (!identifier || !password) {
      return { success: false, message: '请输入 Sub2API 站点的邮箱和密码' };
    }

    const normalizedBase = stripTrailingSlashes(baseUrl);
    const endpoint = '/api/v1/auth/login';

    let session: Sub2ApiLoginSession | null = null;
    let envelopeMessage = '';
    try {
      const payload = await this.fetchJson<unknown>(`${normalizedBase}${endpoint}`, {
        method: 'POST',
        body: JSON.stringify({ email: identifier, password }),
      });
      session = this.parseSub2ApiLoginSession(payload);
      if (!session && this.isSub2ApiTotpChallenge(payload)) {
        return {
          success: false,
          message: '该账号启用了两步验证 (TOTP)，请先在站点完成登录，再用站点会话绑定',
        };
      }
      if (!session) {
        envelopeMessage = this.readEnvelopeString(payload, ['message', 'error', 'reason']);
      }
    } catch (error) {
      const failure = parseSub2ApiVerificationFailure(error);
      const rawMessage = failure.message || (error instanceof Error ? error.message : '');
      return {
        success: false,
        message: this.describeSub2ApiLoginFailure(rawMessage, failure.code),
      };
    }

    if (!session) {
      return { success: false, message: this.describeSub2ApiLoginFailure(envelopeMessage) };
    }

    // The login payload already carries `user`; only fill the gaps from
    // /api/v1/auth/me, and never fail the login when that probe fails.
    let platformUserId = session.platformUserId;
    let displayName = session.displayName || '';
    if (!platformUserId || !displayName) {
      try {
        const me = await this.fetchAuthMe(normalizedBase, session.accessToken);
        platformUserId = platformUserId ?? me.id;
        displayName = displayName || this.getDisplayName(me.username, me.email);
      } catch {
        // Best-effort enrichment only.
      }
    }

    return {
      success: true,
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      ...(session.tokenExpiresAt ? { tokenExpiresAt: session.tokenExpiresAt } : {}),
      username: displayName || identifier,
      ...(platformUserId ? { platformUserId } : {}),
    };
  }

  private readEnvelopeString(payload: unknown, keys: string[]): string {
    if (!isRecord(payload)) return '';
    for (const key of keys) {
      const value = payload[key];
      if (typeof value === 'string' && value.trim()) return value.trim();
    }
    return '';
  }

  private readEnvelopeNumber(payload: Record<string, unknown>, keys: string[]): number {
    for (const key of keys) {
      const value = payload[key];
      if (typeof value === 'number' && Number.isFinite(value)) return value;
      if (typeof value === 'string' && value.trim()) {
        const parsed = Number(value.trim());
        if (Number.isFinite(parsed)) return parsed;
      }
    }
    return Number.NaN;
  }

  /**
   * Parse `{ code: 0, data: { access_token, refresh_token, expires_in } }`.
   *
   * `expires_in` is the documented shape; when a deployment omits it we fall
   * back to the JWT `exp` claim so callers still get a renewal deadline.
   */
  private parseSub2ApiLoginSession(payload: unknown): Sub2ApiLoginSession | null {
    if (!isRecord(payload)) return null;
    const code = typeof payload.code === 'number'
      ? payload.code
      : typeof payload.code === 'string'
        ? Number.parseInt(payload.code.trim(), 10)
        : Number.NaN;
    if (!Number.isFinite(code) || code !== 0) return null;

    const body = payload.data;
    if (!isRecord(body)) return null;

    const accessToken = this.readEnvelopeString(body, ['access_token', 'accessToken', 'token']);
    const refreshToken = this.readEnvelopeString(body, ['refresh_token', 'refreshToken']);
    if (!accessToken) return null;

    const expiresInSeconds = this.readEnvelopeNumber(body, ['expires_in', 'expiresIn']);
    const tokenExpiresAt = Number.isFinite(expiresInSeconds) && expiresInSeconds > 0
      ? Date.now() + Math.trunc(expiresInSeconds) * 1000
      : this.resolveJwtExpiryMs(accessToken);

    // AuthResponse carries `user`, which saves an /api/v1/auth/me round trip.
    const user = asRecord(body.user);
    const platformUserId = user ? parsePositiveInteger(user.id) : undefined;
    const displayName = user
      ? this.getDisplayName(
        typeof user.username === 'string' ? user.username : '',
        typeof user.email === 'string' ? user.email : '',
      )
      : '';

    return {
      accessToken,
      ...(refreshToken ? { refreshToken } : {}),
      ...(tokenExpiresAt ? { tokenExpiresAt } : {}),
      ...(platformUserId ? { platformUserId } : {}),
      ...(displayName ? { displayName } : {}),
    };
  }

  private isSub2ApiTotpChallenge(payload: unknown): boolean {
    return isRecord(payload) && asRecord(payload.data)?.requires_2fa === true;
  }

  private resolveJwtExpiryMs(token: string): number | undefined {
    const parts = token.split('.');
    if (parts.length < 3 || !parts[1]) return undefined;
    try {
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as unknown;
      if (!isRecord(claims)) return undefined;
      const exp = claims.exp;
      const expSeconds = typeof exp === 'number'
        ? exp
        : typeof exp === 'string'
          ? Number.parseInt(exp.trim(), 10)
          : Number.NaN;
      if (!Number.isFinite(expSeconds) || expSeconds <= 0) return undefined;
      return Math.trunc(expSeconds) * 1000;
    } catch {
      return undefined;
    }
  }

  private describeSub2ApiLoginFailure(message: string, reason?: string): string {
    const text = message.trim();
    const reasonText = (reason || '').trim();
    const suffix = reasonText ? ` (${reasonText})` : '';
    const lowered = text.toLowerCase();
    if (/invalid email or password|invalid credentials|incorrect (email|password|username)/.test(lowered)) {
      return `Sub2API 登录失败：邮箱或密码不正确${suffix}`;
    }
    if (/turnstile|captcha|challenge|risk/i.test(lowered)) {
      return `Sub2API 登录被站点验证码/风控拦截，请在站点侧完成验证后重试${suffix}`;
    }
    if (text) return `Sub2API 登录失败：${text}`;
    return 'Sub2API 登录失败：站点未返回可用会话';
  }

  private userInfo(user: Sub2ApiUser): UserInfo {
    return { username: this.getDisplayName(user.username, user.email), email: user.email || undefined };
  }

  override async getUserInfo(baseUrl: string, accessToken: string): Promise<UserInfo | null> {
    const user = await this.fetchAuthMe(baseUrl, accessToken).catch(() => null);
    return user && this.userInfo(user);
  }

  override async verifyToken(
    baseUrl: string, token: string, platformUserId?: number, options?: TokenVerificationOptions,
  ): Promise<TokenVerifyResult> {
    const base = stripTrailingSlashes(baseUrl);
    const user = await this.fetchAuthMe(base, token).catch(() => null);
    if (!user) return super.verifyToken(baseUrl, token, platformUserId, options);

    // 身份和余额来自同一份资料。缺少余额或没有读取 Key 的权限不影响会话验证。
    const amount = parseFiniteNumber(user.balance);
    const balance = amount === undefined ? null
      : this.userBalance(amount, await this.fetchSubscriptionSummary(base, token));
    const apiToken = await this.getApiToken(base, token);
    return { tokenType: 'session', userInfo: this.userInfo(user), balance, apiToken };
  }

  async getBalance(baseUrl: string, accessToken: string): Promise<BalanceInfo> {
    const normalizedBase = stripTrailingSlashes(baseUrl);
    const [user, subscriptionSummary] = await Promise.all([
      this.fetchAuthMe(normalizedBase, accessToken),
      this.fetchSubscriptionSummary(normalizedBase, accessToken),
    ]);
    return this.userBalance(requireBalanceNumber(user.balance), subscriptionSummary);
  }

  private userBalance(amount: number, subscriptionSummary?: SubscriptionSummary): BalanceInfo {
    const balance = this.usdToQuota(amount) / 500000;
    return { currency: 'USD', balance, used: 0, quota: balance, subscriptionSummary };
  }

  // --- Models: Standard OpenAI-compatible endpoint ---
  async getModels(
    baseUrl: string,
    apiToken: string,
    _platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    const normalizedBase = stripTrailingSlashes(baseUrl);
    const directModels = await this.fetchModelsByToken(normalizedBase, apiToken, contextSourceScope);
    if (directModels.length > 0) return directModels;

    // Discover a user key without discarding a possible deployment prefix.
    const managementBases = new Set([normalizedBase, this.resolveManagementBaseUrl(normalizedBase)]);
    const triedTokens = new Set([this.normalizeTokenKeyForCompare(apiToken)]);
    for (const managementBase of managementBases) {
      const discoveredApiToken = await this.getApiToken(managementBase, apiToken);
      if (!discoveredApiToken) continue;
      const tokenKey = this.normalizeTokenKeyForCompare(discoveredApiToken);
      if (triedTokens.has(tokenKey)) continue;
      triedTokens.add(tokenKey);
      const models = await this.fetchModelsByToken(normalizedBase, discoveredApiToken, contextSourceScope);
      if (models.length > 0) return models;
    }
    return [];
  }

  override async getSiteAnnouncements(baseUrl: string, accessToken: string): Promise<SiteAnnouncement[]> {
    try {
      const endpoint = '/api/v1/announcements?page=1&page_size=100';
      const res = await this.fetchJson(`${stripTrailingSlashes(baseUrl)}${endpoint}`, {
        headers: this.buildAuthHeader(accessToken),
      });
      const data = this.parseSub2ApiEnvelope(res, endpoint);
      const rows: SiteAnnouncement[] = [];
      for (const item of readItems(data, 'items')) {
        if (!isRecord(item)) continue;
        const id = Number.parseInt(String(item.id), 10);
        if (!Number.isFinite(id) || id <= 0) continue;
        const title = asTrimmedString(item.title);
        const content = asTrimmedString(item.content);
        if (!title && !content) continue;
        rows.push({
          sourceKey: `announcement:${id}`,
          title: title || `公告 ${id}`,
          ...(title ? {} : { titleGenerated: true }),
          content: content || title,
          level: 'info',
          startsAt: typeof item.starts_at === 'string' ? item.starts_at : undefined,
          endsAt: typeof item.ends_at === 'string' ? item.ends_at : undefined,
          upstreamCreatedAt: typeof item.created_at === 'string' ? item.created_at : undefined,
          upstreamUpdatedAt: typeof item.updated_at === 'string' ? item.updated_at : undefined,
          rawPayload: item,
        });
      }
      return rows;
    } catch {
      return [];
    }
  }

  override async getApiTokens(baseUrl: string, accessToken: string, _platformUserId?: number, onApiTokens?: ApiTokenListObserver): Promise<ApiTokenInfo[]> {
    const { items, canConfirmAbsence } = await this.listApiKeys(stripTrailingSlashes(baseUrl), accessToken);
    const tokens = items.map(({ id: _id, ...token }) => token);
    onApiTokens?.(tokens, canConfirmAbsence);
    return tokens;
  }

  override async getApiToken(baseUrl: string, accessToken: string): Promise<string | null> {
    // 身份验证和模型探测允许账号没有令牌读取权限。显式同步会保留错误。
    const tokens = await this.getApiTokens(baseUrl, accessToken).catch(() => []);
    return selectApiTokenKey(tokens);
  }

  override async getUserGroups(baseUrl: string, accessToken: string): Promise<string[]> {
    const normalizedBase = stripTrailingSlashes(baseUrl);
    const directGroups = await this.listGroups(normalizedBase, accessToken);
    if (directGroups.length > 0) return directGroups;

    const inferredFromKeys = await this.inferGroupsFromKeys(normalizedBase, accessToken);
    if (inferredFromKeys.length > 0) return inferredFromKeys;

    return ['default'];
  }

  override async createApiToken(
    baseUrl: string,
    accessToken: string,
    _platformUserId?: number,
    options?: CreateApiTokenOptions,
  ): Promise<CreateApiTokenResult> {
    const normalizedBase = stripTrailingSlashes(baseUrl);
    const payload: Record<string, unknown> = {
      name: (options?.name || '').trim() || DEFAULT_API_TOKEN_NAME,
    };

    const groupId = Number.parseInt((options?.group || '').trim(), 10);
    if (Number.isFinite(groupId) && groupId > 0) {
      payload.group_id = groupId;
    }

    const expiresInDays = this.resolveExpiresInDays(options?.expiredTime);
    if (expiresInDays) {
      payload.expires_in_days = expiresInDays;
    }

    if (options?.unlimitedQuota === false && Number.isFinite(options.remainQuota)) {
      payload.quota = Math.max(0, Number(options.remainQuota));
    }

    const endpoints = ['/api/v1/keys', '/api/v1/api-keys'];
    const headers = this.buildAuthHeader(accessToken);
    for (const endpoint of endpoints) {
      const { ok, status, data } = await this.submitPanelToken(normalizedBase + endpoint, headers, JSON.stringify(payload));
      if (status === 404 || status === 405) continue;
      if (!ok) return false;
      if (typeof data.code !== 'number' || (data.code === 0 && data.data === undefined)) throw unconfirmedTokenCreation();
      if (data.code !== 0 || data.data === false || (isRecord(data.data) && data.data.success === false)) return false;
      return panelTokenReceipt(data.data);
    }
    return false;
  }

  override async deleteApiToken(
    baseUrl: string,
    accessToken: string,
    tokenKey: string,
  ): Promise<boolean> {
    const targetKey = this.normalizeTokenKeyForCompare(tokenKey);
    if (!targetKey || isMaskedTokenValue(targetKey)) return false;
    const base = stripTrailingSlashes(baseUrl);
    try {
      const { items, path, canConfirmAbsence } = await this.listApiKeys(base, accessToken, targetKey);
      const match = items.find((item) => this.normalizeTokenKeyForCompare(item.key) === targetKey);
      if (!match) return canConfirmAbsence;
      const endpoint = `${path}/${match.id}`;
      const response = await this.fetchJson<unknown>(base + endpoint, {
        method: 'DELETE', headers: this.buildAuthHeader(accessToken),
      });
      const data = this.parseSub2ApiEnvelope(response, endpoint);
      return data !== false && !(isRecord(data) && data.success === false);
    } catch {
      return false;
    }
  }
}
