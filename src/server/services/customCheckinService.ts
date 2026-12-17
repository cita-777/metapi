import { ZodError } from 'zod';
import {
  buildCheckinConfig, getCheckinField, matchesCheckinRule, parseSiteCheckinConfig, resolveCheckinUrl,
  type CustomCheckinConfig, type CustomCheckinResult, type CheckinRequest,
} from '../shared/siteCheckin.js';
import { getCredentialModeFromExtraConfig, resolveProxyUrlFromExtraConfig } from './accountExtraConfig.js';
import { withSiteRecordProxyRequestInit } from './siteProxy.js';
import { fetchWithManagementTimeout } from './platforms/upstreamRequestTimeout.js';

const MAX_RESPONSE_BYTES = 64 * 1024;
type Site = Parameters<typeof withSiteRecordProxyRequestInit>[0] & { url: string };
type Account = { accessToken: string; extraConfig: string | null };
type Packet = { root: Record<string, unknown>; data: Record<string, unknown>; status: number };
class CheckinRequestError extends Error {
  constructor(readonly outcome: CustomCheckinResult['outcome'], message: string) { super(message); }
}
const result = (outcome: CustomCheckinResult['outcome'], message: string): CustomCheckinResult => ({
  outcome, message, success: outcome === 'claimed' || outcome === 'already_done' || outcome === 'ready', reward: '0',
});
function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

async function readBoundedJson(response: Response): Promise<Record<string, unknown>> {
  if (Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES) throw new Error('response size');
  const reader = response.body?.getReader();
  if (!reader) throw new Error('empty response');
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error('response size');
      chunks.push(value);
    }
  } finally { await reader.cancel().catch(() => undefined); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
  if (!isRecord(parsed)) throw new Error('invalid JSON object');
  return parsed;
}

async function request(input: {
  site: Site; account: Account; token: string; config: CustomCheckinConfig; endpoint: CheckinRequest; now: Date;
}): Promise<Packet> {
  const { site, account, token, config, endpoint, now } = input;
  const url = resolveCheckinUrl(site.url, endpoint.path, config.timeZone, now);
  const init = withSiteRecordProxyRequestInit(site, {
    method: endpoint.method, headers: { accept: 'application/json', ...endpoint.headers },
    body: endpoint.body === undefined ? undefined : JSON.stringify(endpoint.body),
    signal: AbortSignal.timeout(15_000), redirect: 'manual',
  }, resolveProxyUrlFromExtraConfig(account.extraConfig));
  // Network options/UA are inherited; account identity is never inherited from
  // a site's static headers, even when its override-headers option is enabled.
  const headers = new Headers(init.headers as HeadersInit);
  for (const key of ['authorization', 'cookie', 'host', 'proxy-authorization', 'x-api-key', 'api-key', 'x-auth-token', 'new-api-user', 'veloera-user', 'voapi-user', 'user-id', 'x-user-id', 'rix-api-user', 'neo-api-user', 'x-forwarded-for', 'x-real-ip']) headers.delete(key);
  headers.set('authorization', `Bearer ${token}`);
  headers.set('accept', 'application/json');
  if (endpoint.body !== undefined) headers.set('content-type', 'application/json');
  else headers.delete('content-type');
  const response = await fetchWithManagementTimeout(url, { ...init, headers: Object.fromEntries(headers), redirect: 'manual' });
  const fail = (outcome: CustomCheckinResult['outcome'], message: string): never => {
    void response.body?.cancel().catch(() => undefined);
    throw new CheckinRequestError(outcome, message);
  };
  if (response.status >= 300 && response.status < 400) fail('config_error', '签到接口不允许重定向，请检查本站相对路径');
  if (response.status === 401) fail('auth_required', '网页会话已过期或无效，请更新账号会话');
  if (response.status === 403) fail('manual_required', '签到接口拒绝访问，可能需要人工验证；不会标记模型账号失效');
  if (response.status === 404 || response.status === 405) fail('config_error', '自定义签到接口不存在或请求方法不匹配');
  if (!response.ok && response.status !== 409) fail('failed', `签到接口请求失败（HTTP ${response.status}）`);
  let root: Record<string, unknown>;
  try { root = await readBoundedJson(response as unknown as Response); }
  catch { throw new CheckinRequestError('failed', '签到接口未返回有效的 JSON 对象或响应过大'); }
  if (root.code === 401 || root.code === '401' || root.code === 'UNAUTHORIZED' || root.reason === 'INVALID_TOKEN') {
    throw new CheckinRequestError('auth_required', '网页会话已过期或无效，请更新账号会话');
  }
  const data = config.response.envelope === 'code-data' && isRecord(root.data) ? root.data : root;
  return { root, data, status: response.status };
}
function validateBusiness(packet: Packet, config: CustomCheckinConfig): void {
  const { root, status } = packet;
  if (status < 200 || status >= 300 || root.success === false || root.error
    || (Object.hasOwn(root, 'code') && root.code !== 0)
    || (config.response.envelope === 'code-data' && (root.code !== 0 || !isRecord(root.data)))) {
    throw new CheckinRequestError('failed', '签到接口返回业务失败或不匹配的响应结构');
  }
}
function metadata(packet: Packet, config: CustomCheckinConfig): Partial<CustomCheckinResult> {
  const streak = config.response.streakPath ? getCheckinField(packet.data, config.response.streakPath) : undefined;
  const resetAt = config.response.resetAtPath ? getCheckinField(packet.data, config.response.resetAtPath) : undefined;
  return {
    ...(typeof streak === 'number' && Number.isFinite(streak) && streak >= 0 ? { streak } : {}),
    ...(typeof resetAt === 'string' && resetAt.length < 80 && Number.isFinite(Date.parse(resetAt)) ? { resetAt } : {}),
  };
}

export async function executeCustomCheckin(input: {
  site: Site; account: Account; config: CustomCheckinConfig; statusOnly?: boolean; now?: Date;
}): Promise<CustomCheckinResult> {
  try {
    const parsed = parseSiteCheckinConfig(input.config);
    if (parsed?.mode !== 'custom') return result('config_error', '未配置自定义签到');
    const config = parsed;
    const now = input.now ?? new Date();
    // Validate both destinations before the first request, even for status-only.
    resolveCheckinUrl(input.site.url, config.claimRequest.path, config.timeZone, now);
    if (config.statusRequest) resolveCheckinUrl(input.site.url, config.statusRequest.path, config.timeZone, now);
    const token = input.account.accessToken?.trim().replace(/^Bearer\s+/i, '');
    if (!token || /[\r\n]/.test(token) || getCredentialModeFromExtraConfig(input.account.extraConfig) === 'apikey') {
      return result('auth_required', '此账号缺少网页会话令牌，模型 API Key 不能用于签到');
    }
    const call = (endpoint: CheckinRequest) => request({ ...input, config, token, endpoint, now });
    if (config.statusRequest) {
      const state = await call(config.statusRequest);
      validateBusiness(state, config);
      if (config.response.statusSuccess && !matchesCheckinRule(state.data, config.response.statusSuccess)) return result('failed', '签到状态响应不匹配配置，请检查业务成功规则');
      if (config.response.checkedIn && !hasRuleFields(state.data, config.response.checkedIn)) return result('failed', '签到状态字段缺失，请检查响应映射');
      if (config.response.inactive && matchesCheckinRule(state.data, config.response.inactive)) return result('inactive', '签到活动未开放或当前账号不可用');
      if (config.response.checkedIn && matchesCheckinRule(state.data, config.response.checkedIn)) {
        return { ...result('already_done', '今日已完成签到'), ...metadata(state, config) };
      }
      if (config.response.eligible && !matchesCheckinRule(state.data, config.response.eligible)) return result('not_due', '当前暂不可领取，请等待本站签到时段或额度条件');
      if (input.statusOnly) return { ...result('ready', '当前可签到，尚未发起领取'), ...metadata(state, config) };
    } else if (input.statusOnly) return result('config_error', '未配置只读状态接口，不能读取状态');
    const claim = await call(config.claimRequest).catch((error) => {
      if (error instanceof CheckinRequestError) throw error;
      throw new CheckinRequestError('claim_uncertain', '领取请求未收到确定响应，结果不明确；不会自动重试，请先读取本站签到状态');
    });
    if (config.response.already && (matchesCheckinRule(claim.root, config.response.already) || matchesCheckinRule(claim.data, config.response.already))) {
      return result('already_done', '今日已完成签到');
    }
    validateBusiness(claim, config);
    if (!matchesCheckinRule(claim.data, config.response.claimSuccess)) return result('failed', '领取响应未满足业务成功条件，请检查响应映射');
    const reward = config.response.rewardPath ? getCheckinField(claim.data, config.response.rewardPath) : undefined;
    const rawReward = typeof reward === 'number' && Number.isFinite(reward) && reward >= 0 ? reward : undefined;
    const normalized = rawReward !== undefined && config.reward.multiplier !== null ? rawReward * config.reward.multiplier : 0;
    const normalizedReward = Number.isFinite(normalized) ? Math.round(normalized * 1_000_000) / 1_000_000 : 0;
    return {
      ...result('claimed', '签到领取成功'), ...metadata(claim, config),
      reward: String(normalizedReward), rawReward, rewardUnit: config.reward.unit, rewardAggregatable: config.reward.multiplier !== null,
    };
  } catch (error) {
    if (error instanceof CheckinRequestError) return { ...result(error.outcome, error.message), ...(error.outcome === 'claim_uncertain' ? { claimUncertain: true } : {}) };
    // Never log URLs, request headers, response bodies, or a thrown upstream
    // message: any of them can contain web-session credentials.
    return result(error instanceof SyntaxError || error instanceof ZodError ? 'config_error' : 'failed', '自定义签到配置或网络请求失败；领取结果不明确时请先查询状态');
  }
}

/**
 * One read-only status fetch used while configuring a site: it validates the
 * account's web session, resolves the same-origin path and returns the raw JSON
 * so the caller can recognise the protocol without the user filling rules.
 */
export async function readRawCheckinStatus(input: {
  site: Site; account: Account; statusPath: string; claimPath: string;
}): Promise<Record<string, unknown>> {
  const token = input.account.accessToken?.trim().replace(/^Bearer\s+/i, '');
  if (!token || /[\r\n]/.test(token) || getCredentialModeFromExtraConfig(input.account.extraConfig) === 'apikey') {
    throw new CheckinRequestError('auth_required', '此账号缺少网页会话令牌，不能读取签到状态');
  }
  const config = buildCheckinConfig('claim', input.statusPath, input.claimPath);
  resolveCheckinUrl(input.site.url, config.statusRequest!.path, config.timeZone);
  resolveCheckinUrl(input.site.url, config.claimRequest.path, config.timeZone);
  const packet = await request({ site: input.site, account: input.account, token, config, endpoint: config.statusRequest!, now: new Date() });
  return packet.root;
}

// Rules use own-properties only, including checks of false-valued status flags.
function hasRuleFields(data: unknown, rule: import('../shared/siteCheckin.js').CheckinRule): boolean {
  if ('all' in rule) return rule.all.every((child) => hasRuleFields(data, child));
  if ('any' in rule) return rule.any.some((child) => hasRuleFields(data, child));
  return getCheckinField(data, rule.path) !== undefined;
}
