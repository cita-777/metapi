import {
  buildProxyBillingDetails,
  estimateProxyCost,
  type EstimateProxyCostInput,
  type ProxyBillingDetails,
  type ProxyBillingPricingOverride,
} from './modelPricingService.js';
import type { ProxyUsageFallbackResult, SelfLogBillingMeta } from './proxyUsageFallbackService.js';
import type { ParsedProxyUsage } from './proxyUsageParser.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';

interface ResolveProxyLogBillingInput {
  site: {
    id: number;
    url: string;
    platform: string;
    apiKey?: string | null;
  };
  account: EstimateProxyCostInput['account'];
  tokenValue?: string;
  modelName: string;
  parsedUsage: ParsedProxyUsage;
  resolvedUsage: Omit<ProxyUsageFallbackResult, 'usageSource'>;
}

function toPricingOverride(meta: SelfLogBillingMeta | null): ProxyBillingPricingOverride | null {
  if (!meta) return null;
  return {
    modelRatio: meta.modelRatio,
    nonInputModelRatio: meta.nonInputModelRatio,
    completionRatio: meta.completionRatio,
    cacheRatio: meta.cacheRatio,
    cacheCreationRatio: meta.cacheCreationRatio,
    groupRatio: meta.groupRatio,
  };
}

export async function resolveProxyLogBilling(
  input: ResolveProxyLogBillingInput,
): Promise<{ estimatedCost: number; billingDetails: ProxyBillingDetails | null }> {
  const selfLogMeta = input.resolvedUsage.selfLogBillingMeta;
  const sub2api = normalizePlatformAlias(input.site.platform) === 'sub2api';
  const recoveredCost = input.resolvedUsage.estimatedCostFromQuota;
  const billingPricingOverride = sub2api && recoveredCost == null ? null : toPricingOverride(selfLogMeta);
  const cacheReadTokens = selfLogMeta?.cacheReadTokens ?? input.parsedUsage.cacheReadTokens;
  const cacheCreationTokens = selfLogMeta?.cacheCreationTokens ?? input.parsedUsage.cacheCreationTokens;
  const promptTokensIncludeCache = selfLogMeta?.promptTokensIncludeCache
    ?? input.parsedUsage.promptTokensIncludeCache;

  const billingInput = {
    site: input.site,
    account: input.account,
    tokenValue: input.tokenValue,
    modelName: input.modelName,
    promptTokens: input.resolvedUsage.promptTokens,
    completionTokens: input.resolvedUsage.completionTokens,
    totalTokens: input.resolvedUsage.totalTokens,
    cacheReadTokens,
    cacheCreationTokens,
    promptTokensIncludeCache,
    billingPricingOverride,
  };

  if (sub2api && input.resolvedUsage.recoveredFromSelfLog && recoveredCost != null) {
    const billingDetails = await buildProxyBillingDetails(billingInput);
    if (billingDetails) {
      // 目录定价会忽略零倍率，实际免费时不得让分项仍显示为收费。
      if (selfLogMeta) billingDetails.pricing.groupRatio = selfLogMeta.groupRatio;
      if (recoveredCost === 0) {
        billingDetails.breakdown = {
          inputPerMillion: 0, outputPerMillion: 0, cacheReadPerMillion: 0, cacheCreationPerMillion: 0,
          inputCost: 0, outputCost: 0, cacheReadCost: 0, cacheCreationCost: 0, totalCost: 0,
        };
      } else {
        billingDetails.breakdown.totalCost = recoveredCost;
      }
    }
    return { estimatedCost: recoveredCost, billingDetails };
  }

  let estimatedCost = await estimateProxyCost(billingInput);
  const billingDetails = await buildProxyBillingDetails(billingInput);
  if (recoveredCost != null && recoveredCost > 0 && (input.resolvedUsage.recoveredFromSelfLog || estimatedCost <= 0)) {
    estimatedCost = recoveredCost;
  }

  return {
    estimatedCost,
    billingDetails,
  };
}
