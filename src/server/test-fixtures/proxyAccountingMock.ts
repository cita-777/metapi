import { beforeEach, vi } from 'vitest';

type ResolveUsage = typeof import('../services/proxyUsageFallbackService.js').resolveProxyUsageWithSelfLogFallback;
type ProxyLog = typeof import('../db/index.js').schema.proxyLogs.$inferInsert;

// 路由测试没有上游自查日志。保留实际用量来源，不能把未提供的费用当成免费。
const { modelEndpoints, resolveUsage, logValues } = vi.hoisted(() => ({
  modelEndpoints: new Map<string, string[]>(),
  resolveUsage: vi.fn<ResolveUsage>(async ({ usage, upstreamUsagePresent }) => ({
    ...usage,
    recoveredFromSelfLog: false,
    estimatedCostFromQuota: null,
    selfLogBillingMeta: null,
    usageSource: upstreamUsagePresent ? 'upstream' : 'unknown',
  })),
  logValues: vi.fn((_row: ProxyLog) => ({ run: () => ({ changes: 1 }) })),
}));

vi.mock(import('../services/modelPricingService.js'), () => ({
  estimateProxyCost: async () => 0,
  buildProxyBillingDetails: async () => null,
  fetchModelPricingCatalog: async () => null,
  getCachedModelEndpointTypes: ({ modelName }) => modelEndpoints.get(modelName),
}));

vi.mock(import('../services/proxyUsageFallbackService.js'), () => ({
  resolveProxyUsageWithSelfLogFallback: resolveUsage,
}));

beforeEach(() => {
  modelEndpoints.clear();
  resolveUsage.mockReset();
  logValues.mockClear();
});

export { modelEndpoints, resolveUsage, logValues };
