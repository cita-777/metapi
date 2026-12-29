import { z } from 'zod';
import { recordIdSchema as id, timezoneSchema } from './adminDataContract.js';
import type { MarketplaceModel } from './modelsMarketplace.js';
import type { DashboardInsightResponse } from './routingInsights.js';

const count = z.int().nonnegative();
const metric = z.number().nullable();
const text = z.string().nullable();
const labels = z.array(z.string());
const scope = z.enum(['all', 'account', 'oauth']);
export const scopeSchema = z.strictObject({ scope });
export const siteStatsQuerySchema = z.strictObject({ days: z.int().min(1).max(90), refresh: z.boolean().optional() });
export const taskReceiptSchema = z.strictObject({ taskId: z.string().min(1), reused: z.boolean() });
export const resourceCountsSchema = z.strictObject({ sites: count, models: count, routes: count });
export const resourceSummarySchema = z.strictObject({
  totalModels: count, siteModelCounts: z.record(z.string(), count), totalRoutes: count, readyRoutes: count, hasCalls: z.boolean(),
});
const outcomes = z.object({ total: count, success: count, failed: count });
export const dashboardSummarySchema = z.object({
  generatedAt: z.string(), totalBalance: z.number(), totalUsed: z.number(), todaySpend: z.number(), todayReward: z.number(),
  activeAccounts: count, totalAccounts: count, todayCheckin: outcomes, proxy24h: outcomes.extend({ totalTokens: count }),
  performance: z.object({ windowSeconds: count, requestsPerMinute: z.number(), tokensPerMinute: z.number() }),
});
export const dashboardHistorySchema = z.object({
  siteAvailability: z.array(z.object({
    siteId: id, siteName: z.string(), totalRequests: count, availabilityPercent: metric, averageLatencyMs: metric,
    buckets: z.array(z.object({ startUtc: z.string(), totalRequests: count, successCount: count, availabilityPercent: metric })),
  })),
  modelAnalysis: z.object({ callRanking: z.array(z.object({ model: z.string(), calls: count, spend: z.number() })) }),
});

// z.record 会跳过名为 __proto__ 的站点。逐项校验后用无原型对象还原，缺席的站点也不会命中继承属性。
const siteUsage = z.object({ spend: z.number(), calls: count });
type UsageBySiteName = Record<string, z.infer<typeof siteUsage>>;
const usageBySiteName = z.preprocess(
  (sites: UsageBySiteName) => {
    if (typeof sites !== 'object' || sites === null || Array.isArray(sites)) return null;
    const prototype = Object.getPrototypeOf(sites);
    return prototype === null || prototype === Object.prototype ? Object.entries(sites) : null;
  },
  z.array(z.tuple([z.string(), siteUsage])),
).transform(entries => {
  const sites: UsageBySiteName = Object.create(null);
  for (const [name, usage] of entries) sites[name] = usage;
  return sites;
});

export const siteStatsSchema = z.object({
  distribution: z.array(z.object({
    siteId: id, siteName: z.string(), platform: text, totalBalance: z.number(), totalSpend: z.number(), accountCount: count,
  })),
  trend: z.array(z.object({ date: z.string(), sites: usageBySiteName })),
});

const sample = z.object({
  id, createdAt: text, modelActual: text, modelRequested: text, status: text, latencyMs: metric, promptTokens: metric,
  completionTokens: metric, totalTokens: metric, estimatedCost: metric, accessType: z.enum(['account', 'oauth', 'unknown']),
  terminationReason: z.enum(['completed', 'upstream_error', 'client_abort', 'timeout', 'unknown']),
  siteId: id.nullable(), siteName: text, platform: text, accountId: id.nullable(), vendor: z.string(),
});
const parts = z.array(z.object({ id: z.string(), label: z.string(), value: z.number() }));
const rows = z.array(z.record(z.string(), z.union([z.number(), z.string()])));
const tuple = z.tuple([z.string(), z.string(), z.string()]);
const flow = z.object({
  stages: tuple, categories: labels, paths: z.array(z.object({ path: tuple, value: z.number() })),
  nodes: z.array(z.object({ key: z.string(), name: z.string(), stage: z.literal([0, 1, 2]) })),
});
const tree = z.array(z.object({
  key: z.string(), name: z.string(), children: z.array(z.object({ key: z.string(), name: z.string(), value: z.number() })),
}));
const aggregates = z.object({
  anchorDay: z.string(),
  totals: z.object({
    recentCount: metric, calls24h: metric, failed24h: metric, spend24h: metric, tokens24h: metric,
    successRate24h: metric, latency: metric, recentKnownSpend: metric, rpm: metric, tpm: metric,
    allSpend: metric, allCalls: metric, daySpend: metric, dayCalls: metric,
  }),
  deltas: z.object({ spend: z.number().optional(), tokens: z.number().optional(), successRate: z.number().optional() })
    .transform(({ spend, tokens, successRate }) => ({ spend, tokens, successRate })),
  accounts: z.record(z.string(), metric), sites: z.record(z.string(), z.object({ calls: count, latency: metric })),
  recentFailures: z.array(sample.extend({ time: z.number() })),
  hourlyBuckets: z.array(z.object({
    id: z.string(), label: z.string(), fullLabel: z.string(), spend: metric, calls: metric, tokens: metric,
    successRate: metric, complete: z.boolean(),
  })),
  modelShareParts: parts, topModelParts: parts,
  providerSeries: z.array(z.object({ key: z.string(), label: z.string() })), spendRows: rows, callRows: rows,
  modelRankRows: z.array(z.object({
    id: z.string(), model: z.string(), fullModel: z.string(), spend: metric, calls: metric,
    tokensK: metric, successRate: metric, avgMs: metric,
  })),
  platformTokenRows: z.array(z.object({ platform: z.string(), inputK: metric, outputK: metric, totalCalls: metric, spend: metric })),
  radarRows: rows, alluvialFlows: z.object({ outcome: flow, spend: flow }), spendTree: tree, callsTree: tree,
  latency: z.object({
    spectrum: z.array(z.object({
      start: z.number(), count, errors: count, histogram: z.array(count), p50: z.number(), p95: z.number(), p99: z.number(),
      min: z.number(), max: z.number(),
    })),
    okLatenciesRecent: z.array(z.number()), okLatenciesPrev: z.array(z.number()), timeoutCount: count, p50Ms: metric, p95Ms: metric,
  }),
});
export const routingInsightsSchema: z.ZodType<DashboardInsightResponse> = z.object({
  generatedAt: z.string(), timezone: timezoneSchema, scope, window: z.object({ from: z.string(), to: z.string() }),
  coverage: z.object({
    from: text, to: z.string(), complete: z.boolean(), unknownAccessCount: count, missingUsageCount: count,
    reason: labels, rowBudget: count,
  }),
  samples: z.array(sample), aggregates: aggregates.optional(),
  calendar: z.object({
    projectedThrough: text, complete: z.boolean(),
    days: z.array(z.object({ date: z.string(), calls: metric, spend: metric, tokens: metric, complete: z.boolean() })),
  }),
  scopeCounts: z.object({ all: count, account: count, oauth: count, unknown: count }),
});

const protocolCounts = z.object({ supported: count, unknown: count, unsupported: count });
const price = z.number().optional();
const model: z.ZodType<MarketplaceModel, MarketplaceModel> = z.object({
  name: z.string(), accountCount: count, tokenCount: count, avgLatency: metric, successRate: metric,
  description: text, tags: labels, supportedEndpointTypes: labels,
  protocolCounts: z.object({ chat: protocolCounts, messages: protocolCounts, responses: protocolCounts, gemini: protocolCounts }).optional(),
  pricingSources: z.array(z.object({
    siteId: id, siteName: z.string(), accountId: id, username: text, ownerBy: text, enableGroups: labels,
    groupPricing: z.record(z.string(), z.object({
      quotaType: z.number(), inputPerMillion: price, outputPerMillion: price, cacheReadPerMillion: price,
      cacheCreationPerMillion: price, perCallInput: price, perCallOutput: price, perCallTotal: price,
    })),
  })),
  accounts: z.array(z.object({
    id, site: z.string(), siteId: id.optional(), platform: z.string().optional(), status: z.string().optional(),
    siteStatus: z.string().optional(), credentialMode: z.enum(['auto', 'session', 'apikey']).optional(),
    oauthProvider: text.optional(), username: text, latency: metric, unitCost: metric, balance: metric, available: z.boolean().optional(),
    tokens: z.array(z.object({ id, name: z.string(), isDefault: z.boolean(), enabled: z.boolean().optional(), available: z.boolean().optional() })),
  })),
  contextLength: metric.optional(), contextSources: z.array(z.object({ accountId: id, contextLength: z.number() })).optional(),
  sources: z.array(z.enum(['account-discovery', 'token-discovery', 'manual', 'pricing-catalog'])).optional(),
  availability: z.enum(['connected', 'disabled', 'unavailable']).optional(), routeIds: z.array(id).optional(),
});
export const catalogQuerySchema = z.strictObject({ includePricing: z.boolean().optional() });
export const catalogSchema = z.object({ models: z.array(model) });
const owner = z.object({ accountId: id, username: text, siteId: id, siteName: z.string() });
export const tokenCandidatesSchema = z.object({
  models: z.record(z.string(), z.array(owner.extend({ tokenId: id, tokenName: z.string(), isDefault: z.boolean() }))),
  modelsWithoutToken: z.record(z.string(), z.array(owner)),
  modelsMissingTokenGroups: z.record(z.string(), z.array(owner.extend({
    missingGroups: labels, requiredGroups: labels, availableGroups: labels, groupCoverageUncertain: z.boolean().optional(),
  }))),
});
export const logClientsSchema = z.array(z.strictObject({ key: z.string(), label: z.string() }));
export const tracesQuerySchema = z.strictObject({ limit: z.int().min(1).max(200) });
const trace = z.object({
  id, createdAt: z.string(), downstreamPath: z.string(), clientKind: text.optional(), requestedModel: text.optional(),
  selectedChannelId: metric.optional(), finalStatus: text.optional(), finalHttpStatus: metric.optional(), finalUpstreamPath: text.optional(),
});
export const tracesSchema = z.object({ items: z.array(trace) });
export const traceDetailSchema = z.object({
  trace: trace.extend({
    updatedAt: text.optional(), stickyHitChannelId: metric.optional(), selectedRouteId: metric.optional(),
    selectedAccountId: metric.optional(), selectedSiteId: metric.optional(), selectedSitePlatform: text.optional(),
    endpointCandidatesJson: text.optional(), endpointRuntimeStateJson: text.optional(), decisionSummaryJson: text.optional(),
    requestHeadersJson: text.optional(), requestBodyJson: text.optional(),
    finalResponseHeadersJson: text.optional(), finalResponseBodyJson: text.optional(),
  }),
  attempts: z.array(z.object({
    id, attemptIndex: count, endpoint: z.string(), requestPath: z.string(), targetUrl: z.string(),
    runtimeExecutor: text.optional(), requestHeadersJson: text.optional(), requestBodyJson: text.optional(),
    responseStatus: metric.optional(), responseHeadersJson: text.optional(), responseBodyJson: text.optional(),
    rawErrorText: text.optional(), recoverApplied: z.boolean().nullable().optional(), downgradeDecision: z.boolean().nullable().optional(),
    downgradeReason: text.optional(), memoryWriteJson: text.optional(), createdAt: text.optional(),
  })),
});
