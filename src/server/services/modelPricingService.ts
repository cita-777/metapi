import { getAdapter } from './platforms/index.js';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { coerceFiniteNumber, roundNonNegativeInteger } from '../shared/numbers.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { normalizeRatio, roundCost } from './pricingMath.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { fetch, type RequestInit as UndiciRequestInit } from 'undici';
import { runOutsideLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';
import { normalizeSiteUrl, withAccountProxyOverride, withSiteProxyRequestInit } from './siteProxy.js';
import {
  getPlatformUserIdFromExtraConfig, getProxyUrlFromExtraConfig, getUseSystemProxyFromExtraConfig, resolveProxyUrlFromExtraConfig,
} from './accountExtraConfig.js';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { prefersNewApiSessionCookie } from './platforms/newApiProtocol.js';
import { readNewApiPanelJson } from './platforms/newApiShield.js';

const PRICE_CACHE_TTL_MS = 10 * 60 * 1000;
const PRICE_CACHE_FAILURE_TTL_MS = 60 * 1000;
const MAX_FAILED_PRICING_KEYS_PER_ACCOUNT = 64;
const PRICING_FETCH_TIMEOUT_MS = 8_000;
const DEFAULT_GROUP = 'default';
const MIN_ROUTING_REFERENCE_COST = 1e-6;
const ROUTING_REFERENCE_USAGE = {
  promptTokens: 500_000,
  completionTokens: 500_000,
  totalTokens: 1_000_000,
};

export interface TokenPricing {
  modelRatio: number;
  nonInputModelRatio?: number;
  completionRatio: number;
  cacheRatio?: number;
  cacheCreationRatio?: number;
  /** 输入免费时其余价格无法用相对输入的倍率表达，保留美元单价。 */
  directPrices?: {
    outputPerMillion: number;
    cacheReadPerMillion?: number;
    cacheCreationPerMillion?: number;
  };
}

export interface PricingModel extends TokenPricing {
  modelName: string;
  quotaType: number;
  /** 各档独立继承基础价格，按输入阈值降序排列。 */
  promptTiers?: Array<TokenPricing & { minPromptTokens: number }>;
  modelPrice: number | null;
  enableGroups: string[];
  modelDescription?: string | null;
  tags?: string[];
  supportedEndpointTypes?: string[];
  ownerBy?: string | null;
}

export interface PricingData {
  models: Map<string, PricingModel>;
  groupRatio: Record<string, number>;
}

export interface ProxyBillingPricingOverride {
  modelRatio: number;
  nonInputModelRatio?: number;
  completionRatio: number;
  cacheRatio?: number;
  cacheCreationRatio?: number;
  groupRatio?: number;
}

interface PricingCacheEntry {
  expiresAt: number;
  data: PricingData | null;
  costs?: Map<string, number>;
  failedKeyUntil?: Map<string, number>;
}

export interface EstimateProxyCostInput {
  site: {
    id: number;
    url: string;
    platform: string;
    apiKey?: string | null;
  };
  account: {
    id: number;
    identityRevision?: number;
    accessToken?: string | null;
    apiToken?: string | null;
    extraConfig: string | null;
  };
  /** 仅供支持按模型 Key 读取目录的适配器取价，不进入缓存或计费明细。 */
  tokenValue?: string;
  modelName: string;
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  cacheReadTokens?: number;
  cacheCreationTokens?: number;
  promptTokensIncludeCache?: boolean | null;
  billingPricingOverride?: ProxyBillingPricingOverride | null;
}

interface ModelGroupPricing {
  quotaType: number;
  inputPerMillion?: number;
  outputPerMillion?: number;
  cacheReadPerMillion?: number;
  cacheCreationPerMillion?: number;
  perCallTotal?: number;
}

interface ModelPricingCatalogEntry {
  modelName: string;
  quotaType: number;
  modelDescription: string | null;
  tags: string[];
  supportedEndpointTypes: string[];
  ownerBy: string | null;
  enableGroups: string[];
  groupPricing: Record<string, ModelGroupPricing>;
}

interface ModelPricingCatalog {
  models: ModelPricingCatalogEntry[];
  groupRatio: Record<string, number>;
}

export interface ProxyBillingDetails {
  quotaType: number;
  usage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    cacheReadTokens: number;
    cacheCreationTokens: number;
    billablePromptTokens: number;
    promptTokensIncludeCache: boolean | null;
  };
  pricing: {
    modelRatio: number;
    completionRatio: number;
    cacheRatio: number;
    cacheCreationRatio: number;
    groupRatio: number;
    minPromptTokens?: number;
    directPrices?: TokenPricing['directPrices'];
  };
  breakdown: {
    inputPerMillion: number;
    outputPerMillion: number;
    cacheReadPerMillion: number;
    cacheCreationPerMillion: number;
    inputCost: number;
    outputCost: number;
    cacheReadCost: number;
    cacheCreationCost: number;
    totalCost: number;
  };
}

const pricingCache = new Map<string, PricingCacheEntry>();
const pendingModelCatalogs = new Map<string, Promise<PricingData | null>>();
const accountCacheKeys = new WeakMap<EstimateProxyCostInput['account'], { fields: unknown[]; key: string }>();

function normalizeModelPrice(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function normalizeGroupRatio(raw: unknown): Record<string, number> {
  const result: Record<string, number> = {};
  if (raw && typeof raw === 'object') {
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      const ratio = coerceFiniteNumber(value, 1);
      if (ratio > 0) result[key] = ratio;
    }
  }

  if (Object.keys(result).length === 0) {
    result[DEFAULT_GROUP] = 1;
  } else if (!(DEFAULT_GROUP in result)) {
    result[DEFAULT_GROUP] = 1;
  }

  return result;
}

function normalizeStringArray(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item || '').trim()).filter(Boolean);
  }

  if (typeof raw === 'string') {
    return raw
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }

  return [];
}

function normalizePricingModels(rawModels: unknown[]): Map<string, PricingModel> {
  const models = new Map<string, PricingModel>();

  for (const raw of rawModels) {
    if (!raw || typeof raw !== 'object') continue;

    const modelName = String((raw as any).model_name || '').trim();
    if (!modelName) continue;

    const quotaType = roundNonNegativeInteger((raw as any).quota_type);
    const modelRatio = coerceFiniteNumber((raw as any).model_ratio, 1);
    const completionRatio = coerceFiniteNumber((raw as any).completion_ratio, 1);
    const cacheRatio = normalizeRatio(
      (raw as any).cache_ratio ?? (raw as any).cacheRatio,
      1,
    );
    const cacheCreationRatio = normalizeRatio(
      (raw as any).cache_creation_ratio
        ?? (raw as any).cacheCreationRatio
        ?? (raw as any).create_cache_ratio
        ?? (raw as any).createCacheRatio,
      1,
    );
    const enableGroupsRaw = (raw as any).enable_groups;
    const enableGroups = Array.isArray(enableGroupsRaw)
      ? enableGroupsRaw.map((item: unknown) => String(item || '').trim()).filter(Boolean)
      : [DEFAULT_GROUP];
    const modelDescriptionRaw = (raw as any).model_description;
    const modelDescription = typeof modelDescriptionRaw === 'string'
      ? (modelDescriptionRaw.trim() || null)
      : null;
    const tags = normalizeStringArray((raw as any).tags);
    const supportedEndpointTypes = normalizeStringArray((raw as any).supported_endpoint_types);
    const ownerByRaw = (raw as any).owner_by;
    const ownerBy = typeof ownerByRaw === 'string' ? (ownerByRaw.trim() || null) : null;

    models.set(modelName, {
      modelName,
      quotaType,
      modelRatio: modelRatio > 0 ? modelRatio : 1,
      completionRatio: completionRatio > 0 ? completionRatio : 1,
      cacheRatio,
      cacheCreationRatio,
      modelPrice: normalizeModelPrice((raw as any).model_price),
      enableGroups: enableGroups.length > 0 ? enableGroups : [DEFAULT_GROUP],
      modelDescription,
      tags,
      supportedEndpointTypes,
      ownerBy,
    });
  }

  return models;
}

function unwrapPayload(payload: unknown): unknown {
  if (!payload || typeof payload !== 'object') return payload;
  if ('data' in (payload as any)) return (payload as any).data;
  return payload;
}

function normalizeCommonPricingPayload(payload: unknown): PricingData | null {
  const maybeData = unwrapPayload(payload);
  if (!Array.isArray(maybeData)) return null;

  const models = normalizePricingModels(maybeData);
  if (models.size === 0) return null;

  const groupRatio = normalizeGroupRatio((payload as any)?.group_ratio);
  return { models, groupRatio };
}

async function fetchJson(url: string, options?: UndiciRequestInit): Promise<unknown> {
  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => {
    controller.abort();
  }, PRICING_FETCH_TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      ...(await withSiteProxyRequestInit(url, {
        ...options,
        signal: controller.signal,
        body: options?.body ?? undefined,
        headers: {
          'Content-Type': 'application/json',
          ...options?.headers,
        },
      })),
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const text = await response.text();
    if (!text) return null;

    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  } catch (error: any) {
    if (error?.name === 'AbortError') {
      throw new Error(`pricing fetch timeout (${Math.round(PRICING_FETCH_TIMEOUT_MS / 1000)}s)`);
    }
    throw error;
  } finally {
    clearTimeout(timeoutHandle);
  }
}

function buildTokenCandidates(input: EstimateProxyCostInput): string[] {
  const candidates = [
    input.account.accessToken,
    input.account.apiToken,
  ].filter((value): value is string => typeof value === 'string' && value.trim().length > 0);

  return Array.from(new Set(candidates));
}

async function fetchCommonPricing(baseUrl: string, token?: string, sitePlatform?: string): Promise<PricingData | null> {
  const platform = normalizePlatformAlias(sitePlatform);
  if (platform === 'new-api') {
    return readNewApiPanelJson(`${baseUrl}/api/pricing`, token, {
      phaseTimeoutMs: PRICING_FETCH_TIMEOUT_MS,
      preferSessionCookie: prefersNewApiSessionCookie(token),
    }, normalizeCommonPricingPayload);
  }

  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const payload = await fetchJson(`${baseUrl}/api/pricing`, { headers });
  return normalizeCommonPricingPayload(payload);
}

export function getModelPricingCacheKey({ site, account }: Pick<EstimateProxyCostInput, 'site' | 'account'>): string {
  // 选路反复读取同一行，复用摘要前也要防止行对象被原地更新。
  const { id, identityRevision, accessToken, apiToken, extraConfig } = account;
  const fields = [site.id, site.url, site.platform, id, identityRevision, accessToken, apiToken, extraConfig];
  const cached = accountCacheKeys.get(account);
  if (cached && fields.every((value, i) => value === cached.fields[i])) return cached.key;

  const extra = parseRecordOrEmpty(extraConfig);
  const digest = createHash('sha256').update(JSON.stringify([
    normalizeSiteUrl(site.url), normalizePlatformAlias(site.platform), identityRevision, accessToken, apiToken,
    getPlatformUserIdFromExtraConfig(extra), getProxyUrlFromExtraConfig(extra), getUseSystemProxyFromExtraConfig(extra),
  ])).digest('hex');
  const key = `${site.id}:${id}:${digest}`;
  accountCacheKeys.set(account, { fields, key });
  return key;
}

function getActivePricing(key: string) {
  const entry = pricingCache.get(key);
  return entry && Date.now() < entry.expiresAt ? entry : undefined;
}

function normalizeModelKey(modelName: string): string {
  return modelName.trim().toLowerCase();
}

function buildRoutingReferenceCostMap(data: PricingData): Map<string, number> {
  const costs = new Map<string, number>();
  for (const model of data.models.values()) {
    // 参考用量只用于统一比较基础价，不能按模拟的输入长度触发长上下文档。
    const base = model.promptTiers ? { ...model, promptTiers: undefined } : model;
    const cost = calculateModelUsageCost(base, ROUTING_REFERENCE_USAGE, data.groupRatio);
    if (!Number.isFinite(cost)) continue;
    costs.set(normalizeModelKey(model.modelName), Math.max(cost, MIN_ROUTING_REFERENCE_COST));
  }
  return costs;
}

async function fetchCommonPricingData(input: EstimateProxyCostInput): Promise<PricingData | null> {
  const { id, platform, url } = input.site;
  const baseUrl = stripTrailingSlashes(url);
  const tokenCandidates = buildTokenCandidates(input);

  for (const token of tokenCandidates) {
    try {
      const data = await fetchCommonPricing(baseUrl, token, platform);
      if (data) return data;
    } catch {
      console.warn(`[model-pricing] 站点 ${id} 的凭据定价查询失败`);
    }
  }

  // Some sites expose pricing publicly.
  try {
    const data = await fetchCommonPricing(baseUrl, undefined, platform);
    if (data) return data;
  } catch {
    console.warn(`[model-pricing] 站点 ${id} 的公开定价查询失败`);
  }

  return null;
}

function expireFailedPricingKey(key: string, digest: string, until: number) {
  const entry = pricingCache.get(key);
  const failures = entry?.failedKeyUntil;
  if (failures?.get(digest) !== until) return;
  failures.delete(digest);
  if (!failures.size && !entry?.data) pricingCache.delete(key);
}

function getPricingCredential(input: EstimateProxyCostInput) {
  const managementKey = usesManagementKey(input.site.platform) ? input.account.accessToken?.trim() : undefined;
  const channelKey = input.tokenValue?.trim();
  const token = channelKey && channelKey !== managementKey ? channelKey : input.account.apiToken?.trim();
  if (!token || token === managementKey) return null;
  return { token, digest: createHash('sha256').update(token).digest('hex') };
}

async function getPricingDataCached(input: EstimateProxyCostInput, refresh = false): Promise<PricingData | null> {
  const key = getModelPricingCacheKey(input);
  const adapter = getAdapter(input.site.platform);
  const active = getActivePricing(key);
  if (!refresh && active && (active.data || !adapter?.getModelPricing)) return active.data;

  // 等待其他 Key 期间行对象可能更新。补查仍使用生成缓存键时的凭据和代理。
  const { url } = input.site;
  const { extraConfig } = input.account;
  const getModelPricing = adapter?.getModelPricing?.bind(adapter);
  const credential = getModelPricing ? getPricingCredential(input) : null;
  let pending = pendingModelCatalogs.get(key);
  while (pending) {
    if (!getModelPricing) return pending;
    const failures = pricingCache.get(key)?.failedKeyUntil;
    if (credential && (failures?.get(credential.digest) ?? 0) > Date.now()) return null;
    const data = await pending;
    if (data) return data;
    // 失败后允许其他 Key 补查。另一个等待者可能已先发起查询。
    pending = pendingModelCatalogs.get(key);
  }
  const now = Date.now();

  const store = (data: PricingData | null, fetchedAt: number, failedKeyUntil?: Map<string, number>) => {
    // 旧凭据的目录到期后不再保留。刷新失败的 Key 可能比原目录更晚结束冷却。
    const time = Date.now();
    for (const [id, entry] of pricingCache) {
      if (entry.expiresAt <= time && !entry.failedKeyUntil?.size) pricingCache.delete(id);
    }
    pricingCache.set(key, {
      expiresAt: fetchedAt + (data ? PRICE_CACHE_TTL_MS : PRICE_CACHE_FAILURE_TTL_MS),
      data, costs: data ? buildRoutingReferenceCostMap(data) : undefined, failedKeyUntil,
    });
    return data;
  };
  // 目录和失败记录由同一连接的请求共享。保留账号代理和取价超时，独立于下游请求的取消。
  const read = (query: () => Promise<PricingData | null>) => {
    const request = runOutsideLogicalRequest(() =>
      withAccountProxyOverride(resolveProxyUrlFromExtraConfig(extraConfig), query))
      .finally(() => pendingModelCatalogs.delete(key));
    pendingModelCatalogs.set(key, request);
    return request;
  };
  if (!getModelPricing) {
    return read(async () => store(await fetchCommonPricingData(input), now));
  }

  if (!credential) return null;
  const { token, digest } = credential;
  const failures = pricingCache.get(key)?.failedKeyUntil ?? new Map<string, number>();
  // 各 Key 独立到期。满额时等待最早的记录到期，不能驱逐仍在冷却的 Key。
  for (const [id, until] of failures) {
    if (until <= now) failures.delete(id);
  }
  if (failures.has(digest) || failures.size >= MAX_FAILED_PRICING_KEYS_PER_ACCOUNT) return null;

  return read(async () => {
    const data = await getModelPricing(stripTrailingSlashes(url), token).catch(() => null);
    if (data) return store(data, now, failures.size ? failures : undefined);
    const failedAt = Date.now();
    const until = failedAt + PRICE_CACHE_FAILURE_TTL_MS;
    failures.set(digest, until);
    setTimeout(expireFailedPricingKey, PRICE_CACHE_FAILURE_TTL_MS, key, digest, until).unref();
    // 刷新失败只让本次 Key 冷却，已有目录和参考价仍按原来的时间过期。
    if (active?.data && failedAt < active.expiresAt) {
      active.failedKeyUntil = failures;
      return null;
    }
    return store(null, failedAt, failures);
  });
}

export function getCachedModelRoutingReferenceCost(
  input: Pick<EstimateProxyCostInput, 'site' | 'account' | 'modelName'>,
): number | null {
  return getActivePricing(getModelPricingCacheKey(input))?.costs?.get(normalizeModelKey(input.modelName)) ?? null;
}

function resolveModel(modelName: string, data: PricingData): PricingModel | null {
  const exact = data.models.get(modelName);
  if (exact) return exact;

  const lower = modelName.toLowerCase();
  for (const [name, model] of data.models.entries()) {
    if (name.toLowerCase() === lower) return model;
  }

  return null;
}

function resolveGroupMultiplier(model: PricingModel, groupRatio: Record<string, number>): number {
  if (model.enableGroups.includes(DEFAULT_GROUP) && groupRatio[DEFAULT_GROUP]) {
    return groupRatio[DEFAULT_GROUP];
  }

  for (const group of model.enableGroups) {
    if (groupRatio[group]) return groupRatio[group];
  }

  const first = Object.values(groupRatio).find((ratio) => ratio > 0);
  return first || 1;
}

function calculatePerCallCost(modelPrice: number | null, multiplier: number): number {
  return roundCost((modelPrice ?? 0) * multiplier);
}

function buildPricingOverrideModel(
  modelName: string,
  pricingOverride: ProxyBillingPricingOverride,
): { model: PricingModel; groupRatio: Record<string, number> } {
  const groupRatio = normalizeRatio(pricingOverride.groupRatio, 1);
  return {
    model: {
      modelName,
      quotaType: 0,
      modelRatio: normalizeRatio(pricingOverride.modelRatio, 1),
      nonInputModelRatio: pricingOverride.nonInputModelRatio,
      completionRatio: normalizeRatio(pricingOverride.completionRatio, 1),
      cacheRatio: normalizeRatio(pricingOverride.cacheRatio, 1),
      cacheCreationRatio: normalizeRatio(pricingOverride.cacheCreationRatio, 1),
      modelPrice: null,
      enableGroups: [DEFAULT_GROUP],
    },
    groupRatio: { [DEFAULT_GROUP]: groupRatio },
  };
}

function normalizeUsageBreakdownInput(usage: {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  cacheReadTokens?: number;
  cacheCreationTokens?: number;
  promptTokensIncludeCache?: boolean | null;
}) {
  const promptTokens = roundNonNegativeInteger(usage.promptTokens);
  const completionTokens = roundNonNegativeInteger(usage.completionTokens);
  const totalTokensRaw = roundNonNegativeInteger(usage.totalTokens);
  const totalTokens = Math.max(totalTokensRaw, promptTokens + completionTokens);
  const cacheReadTokens = roundNonNegativeInteger(usage.cacheReadTokens);
  const cacheCreationTokens = roundNonNegativeInteger(usage.cacheCreationTokens);
  const promptTokensIncludeCache = usage.promptTokensIncludeCache ?? null;
  const hasSplit = promptTokens > 0 || completionTokens > 0;
  const effectivePromptTokens = hasSplit ? promptTokens : totalTokens;
  const billablePromptTokens = promptTokensIncludeCache === false
    ? effectivePromptTokens
    : Math.max(0, effectivePromptTokens - cacheReadTokens - cacheCreationTokens);

  return {
    promptTokens,
    completionTokens,
    totalTokens,
    cacheReadTokens,
    cacheCreationTokens,
    billablePromptTokens,
    promptTokensIncludeCache,
  };
}

function pricesPerMillion(price: TokenPricing, multiplier: number) {
  const { modelRatio, completionRatio, cacheRatio, cacheCreationRatio, directPrices } = price;
  // 输入免费时，输出和缓存可按独立美元单价或非输入倍率收费。
  const nonInputRatio = price.nonInputModelRatio ?? modelRatio;
  return {
    inputPerMillion: roundCost(modelRatio * 2 * multiplier),
    outputPerMillion: roundCost((directPrices?.outputPerMillion ?? nonInputRatio * completionRatio * 2) * multiplier),
    cacheReadPerMillion: roundCost((directPrices?.cacheReadPerMillion ?? nonInputRatio * (cacheRatio ?? 1) * 2) * multiplier),
    cacheCreationPerMillion: roundCost((directPrices?.cacheCreationPerMillion ?? nonInputRatio * (cacheCreationRatio ?? 1) * 2) * multiplier),
  };
}

export function calculateModelUsageBreakdown(
  model: PricingModel,
  usage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    cacheReadTokens?: number;
    cacheCreationTokens?: number;
    promptTokensIncludeCache?: boolean | null;
  },
  groupRatio: Record<string, number>,
): ProxyBillingDetails | null {
  if (model.quotaType === 1) {
    return null;
  }

  const multiplier = resolveGroupMultiplier(model, groupRatio);
  const normalizedUsage = normalizeUsageBreakdownInput(usage);
  // 规范化后普通输入与缓存读写已互斥，三者相加可兼容上游合并或拆分上报。
  const totalPrompt = normalizedUsage.billablePromptTokens + normalizedUsage.cacheReadTokens + normalizedUsage.cacheCreationTokens;
  const tier = model.promptTiers?.find((entry) => totalPrompt > entry.minPromptTokens);
  const price = tier ?? model;
  const { inputPerMillion, outputPerMillion, cacheReadPerMillion, cacheCreationPerMillion } = pricesPerMillion(price, multiplier);
  const inputCost = roundCost((normalizedUsage.billablePromptTokens / 1_000_000) * inputPerMillion);
  const outputCost = roundCost((normalizedUsage.completionTokens / 1_000_000) * outputPerMillion);
  const cacheReadCost = roundCost((normalizedUsage.cacheReadTokens / 1_000_000) * cacheReadPerMillion);
  const cacheCreationCost = roundCost((normalizedUsage.cacheCreationTokens / 1_000_000) * cacheCreationPerMillion);
  const totalCost = roundCost(inputCost + outputCost + cacheReadCost + cacheCreationCost);

  return {
    quotaType: model.quotaType,
    usage: normalizedUsage,
    pricing: {
      modelRatio: price.modelRatio,
      completionRatio: price.completionRatio,
      cacheRatio: price.cacheRatio ?? 1,
      cacheCreationRatio: price.cacheCreationRatio ?? 1,
      groupRatio: multiplier,
      ...(tier && { minPromptTokens: tier.minPromptTokens }),
      ...(price.directPrices && { directPrices: price.directPrices }),
    },
    breakdown: {
      inputPerMillion,
      outputPerMillion,
      cacheReadPerMillion,
      cacheCreationPerMillion,
      inputCost,
      outputCost,
      cacheReadCost,
      cacheCreationCost,
      totalCost,
    },
  };
}

export function calculateModelUsageCost(
  model: PricingModel,
  usage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    cacheReadTokens?: number;
    cacheCreationTokens?: number;
    promptTokensIncludeCache?: boolean | null;
  },
  groupRatio: Record<string, number>,
): number {
  const multiplier = resolveGroupMultiplier(model, groupRatio);

  if (model.quotaType === 1) {
    return calculatePerCallCost(model.modelPrice, multiplier);
  }

  const details = calculateModelUsageBreakdown(model, usage, groupRatio);
  assert(details);
  return details.breakdown.totalCost;
}

function compareCatalogModels(a: { modelName: string }, b: { modelName: string }) {
  return a.modelName.localeCompare(b.modelName);
}

function buildModelPricingCatalogFromData(pricingData: PricingData): ModelPricingCatalog {
  const groups = Array.from(new Set([DEFAULT_GROUP, ...Object.keys(pricingData.groupRatio)]));

  const models: ModelPricingCatalogEntry[] = Array.from(pricingData.models.values())
    .map((model) => {
      const allowedGroups = Array.from(new Set([...model.enableGroups, DEFAULT_GROUP]));
      const modelGroups = groups.filter((group) => allowedGroups.includes(group));
      const groupPricing = modelGroups.reduce<Record<string, ModelGroupPricing>>((acc, group) => {
        const multiplier = pricingData.groupRatio[group];
        if (model.quotaType === 1) {
          acc[group] = {
            quotaType: 1,
            perCallTotal: calculatePerCallCost(model.modelPrice, multiplier),
          };
          return acc;
        }

        const prices = pricesPerMillion(model, multiplier);
        acc[group] = {
          quotaType: 0,
          ...prices,
          // 面板自带默认倍率。独立价格目录未提供缓存单价时不要用普通输入价代填。
          cacheReadPerMillion: model.cacheRatio === undefined ? undefined : prices.cacheReadPerMillion,
          cacheCreationPerMillion: model.cacheCreationRatio === undefined ? undefined : prices.cacheCreationPerMillion,
        };
        return acc;
      }, {});

      return {
        modelName: model.modelName,
        quotaType: model.quotaType,
        modelDescription: model.modelDescription || null,
        tags: model.tags || [],
        supportedEndpointTypes: model.supportedEndpointTypes ?? [],
        ownerBy: model.ownerBy || null,
        enableGroups: model.enableGroups,
        groupPricing,
      };
    })
    .sort(compareCatalogModels);

  return {
    models,
    groupRatio: pricingData.groupRatio,
  };
}

export function getCachedModelEndpointTypes(
  input: Pick<EstimateProxyCostInput, 'site' | 'account' | 'modelName'>,
  match: 'exact-first' | 'catalog-order' = 'exact-first',
): readonly string[] | undefined {
  const catalog = getActivePricing(getModelPricingCacheKey(input))?.data;
  if (!catalog) return;
  if (match === 'exact-first') return resolveModel(input.modelName, catalog)?.supportedEndpointTypes;
  // 端点推导沿用价格目录的顺序。仅大小写不同的同名模型可能与精确匹配的结果不同。
  const lower = input.modelName.toLowerCase();
  let first: PricingModel | undefined;
  for (const model of catalog.models.values()) {
    if (model.modelName.toLowerCase() !== lower) continue;
    if (!first || compareCatalogModels(model, first) < 0) first = model;
  }
  return first?.supportedEndpointTypes;
}

export function getCachedModelPricingCatalog(input: EstimateProxyCostInput): ModelPricingCatalog | null {
  const data = getActivePricing(getModelPricingCacheKey(input))?.data;
  return data ? buildModelPricingCatalogFromData(data) : null;
}

export async function fetchModelPricingCatalog(input: EstimateProxyCostInput): Promise<ModelPricingCatalog | null> {
  const pricingData = await getPricingDataCached(input);
  if (!pricingData) return null;
  return buildModelPricingCatalogFromData(pricingData);
}

export async function refreshModelPricingCatalog(input: EstimateProxyCostInput): Promise<ModelPricingCatalog | null> {
  const pricingData = await getPricingDataCached(input, true);
  if (!pricingData) return null;
  return buildModelPricingCatalogFromData(pricingData);
}

export function fallbackTokenCost(totalTokens: number): number {
  return roundCost(roundNonNegativeInteger(totalTokens) / 500_000);
}

export async function estimateProxyCost(input: EstimateProxyCostInput): Promise<number> {
  const promptTokens = roundNonNegativeInteger(input.promptTokens);
  const completionTokens = roundNonNegativeInteger(input.completionTokens);
  const totalTokens = roundNonNegativeInteger(input.totalTokens || (promptTokens + completionTokens));
  const usage = {
    promptTokens,
    completionTokens,
    totalTokens,
    cacheReadTokens: input.cacheReadTokens,
    cacheCreationTokens: input.cacheCreationTokens,
    promptTokensIncludeCache: input.promptTokensIncludeCache,
  };

  try {
    if (input.billingPricingOverride) {
      const pricingOverride = buildPricingOverrideModel(input.modelName, input.billingPricingOverride);
      return calculateModelUsageCost(pricingOverride.model, usage, pricingOverride.groupRatio);
    }

    const pricingData = await getPricingDataCached(input);
    if (!pricingData) {
      return fallbackTokenCost(totalTokens);
    }

    const model = resolveModel(input.modelName, pricingData);
    if (!model) {
      return fallbackTokenCost(totalTokens);
    }

    return calculateModelUsageCost(model, usage, pricingData.groupRatio);
  } catch {
    console.warn('[model-pricing] 代理计费估算失败，使用令牌数估算');
    return fallbackTokenCost(totalTokens);
  }
}

export async function buildProxyBillingDetails(input: EstimateProxyCostInput): Promise<ProxyBillingDetails | null> {
  const promptTokens = roundNonNegativeInteger(input.promptTokens);
  const completionTokens = roundNonNegativeInteger(input.completionTokens);
  const totalTokens = roundNonNegativeInteger(input.totalTokens || (promptTokens + completionTokens));
  const usage = {
    promptTokens,
    completionTokens,
    totalTokens,
    cacheReadTokens: input.cacheReadTokens,
    cacheCreationTokens: input.cacheCreationTokens,
    promptTokensIncludeCache: input.promptTokensIncludeCache,
  };

  try {
    if (input.billingPricingOverride) {
      const pricingOverride = buildPricingOverrideModel(input.modelName, input.billingPricingOverride);
      return calculateModelUsageBreakdown(pricingOverride.model, usage, pricingOverride.groupRatio);
    }

    const pricingData = await getPricingDataCached(input);
    if (!pricingData) return null;

    const model = resolveModel(input.modelName, pricingData);
    if (!model) return null;

    return calculateModelUsageBreakdown(model, usage, pricingData.groupRatio);
  } catch {
    console.warn('[model-pricing] 代理计费明细生成失败');
    return null;
  }
}
