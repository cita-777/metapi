import type { ManagementAccount, ManagementSite } from '../../../../../shared/managementResources';
import { connectionName } from './routes';
import { generatedAt, sample, siteUrl, type Scenario } from './scenarios';

// 站点与连接一一对应，id、名称和余额与路由渠道 fixture 中的同一序号保持一致。
export function managementSite(scenario: Scenario, index: number): ManagementSite {
  const id = index + 1;
  const item = sample(scenario, index);
  return {
    id, name: item.site, url: siteUrl(scenario, index), platform: 'openai', status: 'active',
    isPinned: false, sortOrder: index, globalWeight: 1,
    maxConcurrency: scenario === 'ExtremeNumbers' ? 100000 : 0, useSystemProxy: false,
    externalCheckinUrl: null, checkinPreset: 'auto', checkinDetection: null,
    preserveOriginalContent: false,
    customHeadersOverrideRequestHeaders: false, postRefreshProbeEnabled: false,
    postRefreshProbeModel: '', postRefreshProbeScope: 'single', postRefreshProbeLatencyThresholdMs: 0,
    apiEndpoints: [], accountCount: 1, totalBalanceUsd: item.amount,
    connectionModes: ['apikey'], oauthProvider: null, oauthAccountCount: 0, subscriptionSummary: null, hasProxy: false, hasCustomHeaders: false,
  };
}

export function managementAccount(scenario: Scenario, index: number, modelCount = 1): ManagementAccount {
  const id = index + 1;
  const item = sample(scenario, index);
  const site = managementSite(scenario, index);
  return {
    id, identityRevision: 1, siteId: site.id, username: connectionName(id), displayName: connectionName(id),
    note: '', status: 'active', credentialMode: 'apikey', isPinned: false, sortOrder: index,
    unitCost: item.unitPrice, oauthProvider: null, checkinEnabled: false, balance: item.amount,
    modelCount, lastBalanceRefresh: generatedAt,
    capabilities: { canCheckin: false, canRefreshBalance: true, proxyOnly: false },
    runtimeHealth: { state: 'healthy', reason: '运行状态正常', checkedAt: generatedAt },
    site: { id: site.id, name: site.name, url: site.url, platform: site.platform, status: site.status },
    hasProxy: false, platformUserId: null,
  };
}
