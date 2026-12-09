import type { schema } from '../db/index.js';
import type { ManagementAccount, ManagementSite } from '../shared/managementResources.js';
import type { CheckinDetection } from '../../shared/checkinDetection.js';
import type { AccountOverviewRow } from './accountsOverviewService.js';
import { getAccountDisplayMetadata, getPlatformUserIdFromExtraConfig, getProxyUrlFromExtraConfig } from './accountExtraConfig.js';

type SiteProjectionInput = Omit<typeof schema.sites.$inferSelect, 'checkinDetection'> & {
  checkinDetection: CheckinDetection | null;
  apiEndpoints: Array<typeof schema.siteApiEndpoints.$inferSelect>;
  totalBalance: number;
  accountCount: number;
};

export function projectManagementSite(site: SiteProjectionInput): ManagementSite {
  return {
    id: site.id,
    name: site.name,
    url: site.url,
    platform: site.platform,
    status: site.status,
    isPinned: site.isPinned === true,
    sortOrder: site.sortOrder ?? 0,
    globalWeight: site.globalWeight ?? 1,
    maxConcurrency: site.maxConcurrency,
    useSystemProxy: site.useSystemProxy === true,
    externalCheckinUrl: site.externalCheckinUrl,
    checkinPreset: site.checkinPreset,
    checkinDetection: site.checkinDetection,
    customHeadersOverrideRequestHeaders: site.customHeadersOverrideRequestHeaders === true,
    postRefreshProbeEnabled: site.postRefreshProbeEnabled === true,
    postRefreshProbeModel: site.postRefreshProbeModel ?? '',
    postRefreshProbeScope: site.postRefreshProbeScope === 'all' ? 'all' : 'single',
    postRefreshProbeLatencyThresholdMs: site.postRefreshProbeLatencyThresholdMs ?? 0,
    apiEndpoints: site.apiEndpoints.map((endpoint) => ({
      id: endpoint.id, url: endpoint.url, enabled: endpoint.enabled !== false, sortOrder: endpoint.sortOrder ?? 0,
    })),
    totalBalance: site.totalBalance,
    accountCount: site.accountCount,
    hasProxy: Boolean(site.proxyUrl),
    hasCustomHeaders: Boolean(site.customHeaders),
  };
}

export function projectManagementAccount(account: AccountOverviewRow): ManagementAccount {
  const metadata = getAccountDisplayMetadata(account.extraConfig);
  return {
    id: account.id,
    identityRevision: account.identityRevision,
    siteId: account.siteId,
    username: account.username,
    displayName: metadata.displayName || account.username || `连接 #${account.id}`,
    note: metadata.note,
    status: account.status ?? 'active',
    credentialMode: account.credentialMode,
    isPinned: account.isPinned === true,
    sortOrder: account.sortOrder ?? 0,
    unitCost: account.unitCost,
    oauthProvider: account.oauthProvider,
    checkinEnabled: account.checkinEnabled === true,
    balance: account.capabilities.canRefreshBalance && account.lastBalanceRefresh ? account.balance : null,
    modelCount: account.modelCount,
    lastBalanceRefresh: account.lastBalanceRefresh,
    capabilities: account.capabilities,
    runtimeHealth: { state: account.runtimeHealth.state, reason: account.runtimeHealth.reason, checkedAt: account.runtimeHealth.checkedAt },
    site: { id: account.site.id, name: account.site.name, url: account.site.url, platform: account.site.platform, status: account.site.status },
    hasProxy: Boolean(getProxyUrlFromExtraConfig(account.extraConfig)),
    platformUserId: getPlatformUserIdFromExtraConfig(account.extraConfig) ?? null,
  };
}
