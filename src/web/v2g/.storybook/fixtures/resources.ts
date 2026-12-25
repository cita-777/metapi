import type { ManagementAccount, ManagementDownstreamKey, ManagementSite } from '../../../../shared/managementResources';
import { managementAccount, managementSite } from '@/demo/fixtures/resources';
import { generatedAt, sample, type Scenario } from '@/demo/fixtures/scenarios';

export interface SiteRecord {
  id: string;
  site: ManagementSite;
  accounts: ManagementAccount[];
}

const HEALTH: Partial<ManagementAccount>[] = [
  {},
  { runtimeHealth: { state: 'degraded', reason: '响应变慢', checkedAt: generatedAt } },
  { status: 'expired' },
  { status: 'disabled' },
];

/** 依次是连接很多、只有一个连接、没有连接和停用的站点。 */
export function siteRecords(scenario: Scenario): SiteRecord[] {
  if (scenario === 'Empty') return [];
  return [12, 1, 0, 3].map((count, index) => {
    const site: ManagementSite = {
      ...managementSite(scenario, index),
      accountCount: count,
      status: index === 3 ? 'disabled' : 'active',
      globalWeight: index === 1 ? 1 : 99.99,
      useSystemProxy: index !== 1,
    };
    const accounts = Array.from({ length: count }, (_, position): ManagementAccount => {
      const account = managementAccount(scenario, position, scenario === 'ExtremeNumbers' ? 999_999 : 12);
      const reason = scenario === 'LongText' ? `上游返回 HTTP 502：${sample(scenario).model}` : '连接超时';
      return {
        ...account,
        id: (index + 1) * 100 + position,
        siteId: site.id,
        displayName: scenario === 'LongText' ? sample(scenario, position).route : account.displayName,
        ...(position === 4
          ? { runtimeHealth: { state: 'unhealthy', reason, checkedAt: generatedAt } }
          : HEALTH[position % HEALTH.length]),
        site: { id: site.id, name: site.name, url: site.url, platform: site.platform, status: site.status },
      };
    });
    return { id: String(site.id), site, accounts };
  });
}

/** 依次是有额度、额度用完、不限额度和停用的密钥。 */
export function downstreamKeys(scenario: Scenario): ManagementDownstreamKey[] {
  if (scenario === 'Empty') return [];
  return Array.from({ length: 4 }, (_, index) => {
    const item = sample(scenario, index);
    return {
      id: index + 1,
      name: item.route,
      keyMasked: 'sk-abc****wxyz',
      description: null,
      groupName: item.site,
      tags: [item.model, `标签 ${index + 1}`],
      enabled: index !== 3,
      expiresAt: index === 0 ? '2099-01-15T08:00:00.000Z' : null,
      maxCost: index === 2 ? null : item.amount * (index === 1 ? 1 : 2),
      usedCost: item.amount,
      maxRequests: index === 2 ? null : item.tokens * 2,
      usedRequests: item.tokens,
      supportedModels: Array.from({ length: 120 }, (_, model) => `nebula-chat-${model + 1}`),
      allowedRouteIds: [],
      siteWeightMultipliers: {},
      excludedSiteIds: [],
      excludedCredentialRefs: [],
      lastUsedAt: generatedAt,
      createdAt: generatedAt,
      updatedAt: generatedAt,
    };
  });
}
