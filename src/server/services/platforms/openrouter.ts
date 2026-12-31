import { createHash } from 'node:crypto';
import { detectPlatformByUrlHint, normalizeOpenRouterUrl } from '../../../shared/platformIdentity.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import type { OpenRouterKey } from '../../../shared/managementResources.js';
import { asFiniteNumber, parseFiniteNumber } from '../../shared/numbers.js';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { buildEndpointModelContextLengthScope, extractContextLengthsFromPayload, setModelContextLengths } from '../modelContextLengthCache.js';
import type { PricingModel, TokenPricing } from '../modelPricingService.js';
import { ApiTokenCreationError, DEFAULT_API_TOKEN_NAME, type BalanceInfo, type CreateApiTokenOptions, type TokenVerifyResult } from './base.js';
import { collectKeyPages } from './keyPagination.js';
import { resolveOpenRouterApiUrl } from './openrouterUrl.js';
import { StandardApiProviderAdapterBase } from './standardApiProvider.js';

export class OpenRouterRequestError extends Error {
  constructor(message: string, readonly status?: number, readonly unconfirmed = false) {
    super(message);
  }

  static unconfirmedWrite() {
    return new OpenRouterRequestError(unknownKeyResult, undefined, true);
  }
}

export const unknownKeyResult = '结果未确认，请刷新列表核对';

export function openRouterKeyHash(value: string) {
  return createHash('sha256').update(value).digest('hex');
}

export type RemoteKey = Omit<OpenRouterKey, 'ref' | 'local' | 'expired'> & {
  hash: string; workspace: string | null; nameFingerprint: string;
};

// 只接收管理页需要的字段。既不转发原始响应，也不把未打码的 Key 当标签展示。
function readRemoteKey(raw: unknown, management: string): RemoteKey {
  const invalid = new OpenRouterRequestError('OpenRouter 返回的数据格式无效');
  if (!isRecord(raw)) throw invalid;
  const hash = asTrimmedString(raw.hash);
  const usage = asFiniteNumber(raw.usage);
  const limit = raw.limit === null ? null : asFiniteNumber(raw.limit);
  const remaining = raw.limit_remaining == null ? null : asFiniteNumber(raw.limit_remaining);
  const expiresAt = asTrimmedString(raw.expires_at) || null;
  if (!/^[a-zA-Z0-9_-]{1,256}$/.test(hash) || hash.includes(management) || /^sk-or-/i.test(hash)
    || typeof raw.disabled !== 'boolean' || usage === undefined || limit === undefined || remaining === undefined
    || (expiresAt && !Number.isFinite(Date.parse(expiresAt)))) throw invalid;
  const name = asTrimmedString(raw.name);
  const label = asTrimmedString(raw.label);
  const hideName = name.includes(management) || name.includes(hash) || /sk-or-/i.test(name);
  const hideLabel = label.includes(management) || label.includes(hash) || (hideName && label.includes(name));
  const reset = asTrimmedString(raw.limit_reset);
  return {
    hash, workspace: asTrimmedString(raw.workspace_id) || null,
    // 删除确认须区分打码或去除首尾空白后相同的名称。缺失、null 和空字符串也分别处理。
    nameFingerprint: openRouterKeyHash(JSON.stringify(raw.name) ?? ''),
    name: !name || hideName ? '••••' : name,
    label: !hideLabel && /(?:\.{3}|[…*•])/.test(label) ? label : '••••',
    disabled: raw.disabled, expiresAt,
    limit, remaining, usage, reset: ['daily', 'weekly', 'monthly'].includes(reset) ? reset : null,
    currentManagement: hash === openRouterKeyHash(management),
  };
}

function isWriteRejection(status: number) {
  return status >= 400 && status < 500 && status !== 408;
}

/** 仅本地校验失败或明确拒绝可释放登记，诊断不带上游原文。 */
export class OpenRouterCreationError extends ApiTokenCreationError {
  get code() {
    return this.outcome === 'not_created' ? 'openrouter_rejected' : 'unconfirmed';
  }

  constructor(reason?: number | 'invalid_limit') {
    if (reason === 'invalid_limit') {
      super('not_created', '消费限额必须是正数（USD）');
    } else if (reason !== undefined && isWriteRejection(reason)) {
      super('not_created', requestFailureMessage(reason, '/keys'));
    } else {
      super('unknown', '可能已创建，请先到 OpenRouter 核对，勿重复提交');
    }
  }
}

function requestFailureMessage(status: number, path: string) {
  if (status === 401) return 'OpenRouter Key 无效或已过期';
  if (status === 403) return path === '/credits' ? '此 Key 无权查看账户余额' : 'OpenRouter 拒绝了操作，请检查 Key 权限';
  if (status === 429) return 'OpenRouter 请求过于频繁，请稍后再试';
  return `OpenRouter 请求失败（HTTP ${status}）`;
}

function supportsText(row: Record<string, unknown>) {
  if (!isRecord(row.architecture)) return false;
  const { input_modalities: inputs, output_modalities: outputs, modality } = row.architecture;
  if (Array.isArray(inputs) && Array.isArray(outputs)) return inputs.includes('text') && outputs.includes('text');
  const [input, output] = asTrimmedString(modality).split('->');
  return input?.split('+').includes('text') && output?.split('+').includes('text');
}

const priceKeys = new Set([
  'prompt', 'completion', 'input_cache_read', 'input_cache_write', 'request', 'image', 'web_search', 'internal_reasoning',
]);

function unitPrice(value: unknown): number | undefined {
  const n = parseFiniteNumber(value);
  return n !== undefined && n >= 0 && Number.isFinite(n * 1_000_000) ? n : undefined;
}

/** 每一档都从美元单价独立换算。覆盖输入单价时，未覆盖的输出和缓存单价不随之变化。 */
function tokenPricing(pricing: Record<string, unknown>): TokenPricing | null {
  const prompt = unitPrice(pricing.prompt);
  const output = unitPrice(pricing.completion);
  if (prompt === undefined || output === undefined
    || (pricing.request !== undefined && parseFiniteNumber(pricing.request) !== 0)) return null;
  const read = unitPrice(pricing.input_cache_read);
  const write = unitPrice(pricing.input_cache_write);
  const ratio = (n: number | undefined) => n === undefined ? undefined : prompt === 0 ? 0 : asFiniteNumber(n / prompt);
  const completionRatio = ratio(output);
  if (completionRatio === undefined) return null;
  const rates: TokenPricing = {
    modelRatio: prompt * 500_000, completionRatio, cacheRatio: ratio(read), cacheCreationRatio: ratio(write),
  };
  if (prompt === 0 && (output || read || write)) {
    rates.directPrices = {
      outputPerMillion: output * 1_000_000,
      cacheReadPerMillion: read === undefined ? undefined : read * 1_000_000,
      cacheCreationPerMillion: write === undefined ? undefined : write * 1_000_000,
    };
  }
  return rates;
}

function modelPrice(modelName: string, pricing: unknown): PricingModel | null {
  if (!isRecord(pricing)) return null;
  const base = tokenPricing(pricing);
  if (!base) return null;
  const model: PricingModel = { modelName, quotaType: 0, ...base, modelPrice: null, enableGroups: ['default'] };
  if (!Array.isArray(pricing.overrides)) return model;

  // 顶层价格已经对应当前时段。只支持整次请求的输入长度条件，不猜测分段、时段组合或未知条件。
  const tiers: NonNullable<PricingModel['promptTiers']> = [];
  for (const entry of pricing.overrides) {
    if (!isRecord(entry)) continue;
    const { min_prompt_tokens: minPromptTokens, ...prices } = entry;
    if (typeof minPromptTokens !== 'number' || !Number.isSafeInteger(minPromptTokens) || minPromptTokens < 0) continue;
    const fields = Object.entries(prices);
    if (!fields.length || fields.some(([key, value]) => !priceKeys.has(key) || unitPrice(value) === undefined)) continue;
    const rates = tokenPricing({ ...pricing, ...prices });
    if (rates) tiers.push({ minPromptTokens, ...rates });
  }
  if (tiers.length) model.promptTiers = tiers.sort((a, b) => b.minPromptTokens - a.minPromptTokens);
  return model;
}

export class OpenRouterAdapter extends StandardApiProviderAdapterBase {
  readonly platformName = 'openrouter';
  readonly supportsApiKeyBalance = true;
  readonly prefersNativeEndpoints = true;

  async detect(url: string) {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  async resolvePrimaryUrl(url: string) {
    return stripTrailingSlashes(normalizeOpenRouterUrl(url));
  }

  // 禁止重定向和自动重试。尤其不能在 POST /keys 结果不明时重发或回显响应正文。
  private async request(baseUrl: string, path: string, token: string, method: 'GET' | 'POST' | 'PATCH' | 'DELETE' = 'GET', body?: object) {
    const uncertain = () => method === 'POST' ? new OpenRouterCreationError() : OpenRouterRequestError.unconfirmedWrite();
    const url = stripTrailingSlashes(resolveOpenRouterApiUrl(this.platformName, baseUrl));
    const signal = AbortSignal.timeout(10_000);
    const response = await this.fetchJsonResponse(`${url}${path}`, {
      method, redirect: 'error', signal,
      headers: { Authorization: `Bearer ${token}` },
      body: body ? JSON.stringify(body) : undefined,
    }).catch(() => {
      if (method !== 'GET') throw uncertain();
      throw new OpenRouterRequestError(signal.aborted ? 'OpenRouter 请求超时' : '无法连接 OpenRouter');
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      const { status } = response;
      if (method === 'POST') throw new OpenRouterCreationError(status);
      if (method !== 'GET' && !isWriteRejection(status)) throw OpenRouterRequestError.unconfirmedWrite();
      throw new OpenRouterRequestError(requestFailureMessage(status, path), status);
    }
    const result: unknown = await response.json().catch(() => {
      if (method === 'GET' && signal.aborted) throw new OpenRouterRequestError('OpenRouter 请求超时');
      return null;
    });
    const confirmed = method === 'GET' || response.status === (method === 'POST' ? 201 : 200);
    if (!confirmed || !isRecord(result) || result.success === false) {
      if (method !== 'GET') throw uncertain();
      throw new OpenRouterRequestError('OpenRouter 返回的数据格式无效');
    }
    return result;
  }

  async listManagedKeys(baseUrl: string, management: string) {
    let offset = 0;
    // 接口只有 offset，没有固定页长或总数。短页后仍继续，直到返回空数组。
    const { items } = await collectKeyPages<RemoteKey>({
      firstPage: 0, pageSize: 1, identity: (key) => key.hash,
      read: async () => {
        const { data } = await this.request(baseUrl, `/keys?include_disabled=true&include_expired=true&offset=${offset}`, management);
        if (!Array.isArray(data)) throw new OpenRouterRequestError('OpenRouter 返回的数据格式无效');
        offset += data.length;
        return { items: data.map((row) => readRemoteKey(row, management)) };
      },
    });
    return items;
  }

  async managedKey(baseUrl: string, management: string, hash: string, method: 'GET' | 'PATCH' | 'DELETE', changes?: object) {
    const result = await this.request(baseUrl, '/keys/' + encodeURIComponent(hash), management, method, changes)
      .catch((error: unknown) => {
        if (error instanceof OpenRouterRequestError && error.status === 404) return undefined;
        throw error;
      });
    if (!result) return undefined;
    if (method === 'DELETE') {
      if (result.deleted !== true) throw OpenRouterRequestError.unconfirmedWrite();
      return null;
    }
    try {
      const key = readRemoteKey(result.data, management);
      if (key.hash !== hash) throw new OpenRouterRequestError('OpenRouter 返回的数据格式无效');
      return key;
    } catch (error) {
      if (method === 'PATCH') throw OpenRouterRequestError.unconfirmedWrite();
      throw error;
    }
  }

  override async verifyToken(baseUrl: string, token: string): Promise<TokenVerifyResult> {
    const { data } = await this.request(baseUrl, '/key', token);
    if (!isRecord(data) || typeof data.is_management_key !== 'boolean') throw new Error('OpenRouter 未返回 Key 类型');
    if (typeof data.expires_at === 'string' && Date.parse(data.expires_at) <= Date.now()) {
      throw new Error('OpenRouter Key 无效或已过期');
    }
    const principal = [data.organization_id, data.workspace_id, data.creator_user_id].map(asTrimmedString);
    return {
      tokenType: data.is_management_key ? 'session' : 'apikey',
      managementPrincipal: data.is_management_key && principal.some(Boolean)
        ? createHash('sha256').update(JSON.stringify(principal)).digest('hex') : undefined,
    };
  }

  override async getBalance(baseUrl: string, token: string): Promise<BalanceInfo> {
    const { data } = await this.request(baseUrl, '/credits', token);
    const quota = asFiniteNumber(isRecord(data) ? data.total_credits : undefined);
    const used = asFiniteNumber(isRecord(data) ? data.total_usage : undefined);
    if (quota === undefined || used === undefined || !Number.isFinite(quota - used)) throw new Error('OpenRouter 未返回有效余额');
    return { currency: 'USD', balance: quota - used, used, quota };
  }

  private async catalog(baseUrl: string, token: string) {
    const { data } = await this.request(baseUrl, '/models/user', token);
    if (!Array.isArray(data)) throw new Error('OpenRouter 未返回有效模型列表');
    return data.filter(isRecord).filter(supportsText);
  }

  async getModels(baseUrl: string, token: string, _userId?: number, scope?: string) {
    const data = await this.catalog(baseUrl, token);
    setModelContextLengths(extractContextLengthsFromPayload({ data }), scope || buildEndpointModelContextLengthScope(baseUrl));
    return [...new Set(data.map((row) => asTrimmedString(row.id)).filter(Boolean))];
  }

  async getModelPricing(baseUrl: string, token: string) {
    const models = new Map<string, PricingModel>();
    for (const row of await this.catalog(baseUrl, token)) {
      const id = asTrimmedString(row.id);
      const model = id && modelPrice(id, row.pricing);
      if (model) models.set(id, model);
    }
    return { models, groupRatio: { default: 1 } };
  }

  override async createApiToken(baseUrl: string, token: string, _userId?: number, options?: CreateApiTokenOptions) {
    const limit = options?.limitUsd;
    if (limit !== undefined && (!Number.isFinite(limit) || limit <= 0)) {
      throw new OpenRouterCreationError('invalid_limit');
    }
    const name = options?.name?.trim() || DEFAULT_API_TOKEN_NAME;
    const { data, key } = await this.request(baseUrl, '/keys', token, 'POST', { name, limit });
    const value = asTrimmedString(key);
    const hash = isRecord(data) ? asTrimmedString(data.hash) : '';
    if (!value || value === token || isMaskedTokenValue(value)
      || (isRecord(data) && (data.is_management_key === true || value === hash || value === data.label))) {
      throw new OpenRouterCreationError();
    }
    return { key: value, hash: hash && !hash.includes(value) && !hash.includes(token) ? hash : undefined };
  }
}
