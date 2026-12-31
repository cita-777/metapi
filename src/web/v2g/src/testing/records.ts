import { makeBatchResult } from '../../../../shared/batchWrite.js';
import { getSiteConnectionModes } from '../../../../shared/siteConnectionModes.js';
import type {
  ManagementAccount,
  ManagementDownstreamKey,
  ManagementSite,
  ManagementToken,
} from '../../../../shared/managementResources';
import type { ManagedRoute, ManagedRouteChannel, RouteSummary } from '../../../../shared/routingManagement';

/** 测试用的合成记录：默认都是正常可用的状态，每条测试只写出它关心的字段。 */

export function site(value: Partial<ManagementSite> = {}): ManagementSite {
  const id = value.id ?? 1;
  return {
    id,
    name: `站点 ${id}`,
    url: `https://site-${id}.example.test`,
    platform: 'new-api',
    status: 'active',
    isPinned: false,
    sortOrder: 0,
    globalWeight: 1,
    maxConcurrency: 0,
    useSystemProxy: false,
    externalCheckinUrl: null,
    checkinPreset: 'auto',
    checkinDetection: null,
    preserveOriginalContent: false,
    customHeadersOverrideRequestHeaders: false,
    postRefreshProbeEnabled: false,
    postRefreshProbeModel: '',
    postRefreshProbeScope: 'single',
    postRefreshProbeLatencyThresholdMs: 0,
    apiEndpoints: [],
    accountCount: 1,
    totalBalanceUsd: null,
    subscriptionSummary: null,
    connectionModes: getSiteConnectionModes(value.platform ?? 'new-api', Boolean(value.oauthProvider)),
    oauthProvider: null,
    oauthAccountCount: 0,
    hasProxy: false,
    hasCustomHeaders: false,
    ...value,
  };
}

export function account(value: Partial<ManagementAccount> = {}): ManagementAccount {
  const id = value.id ?? 1;
  const siteId = value.siteId ?? value.site?.id ?? 1;
  return {
    id,
    identityRevision: 1,
    siteId,
    username: `user-${id}`,
    displayName: '',
    note: '',
    status: 'active',
    credentialMode: 'apikey',
    isPinned: false,
    sortOrder: 0,
    unitCost: null,
    oauthProvider: null,
    checkinEnabled: false,
    balance: null,
    modelCount: 3,
    lastBalanceRefresh: null,
    capabilities: { canCheckin: false, canRefreshBalance: false, proxyOnly: true },
    runtimeHealth: { state: 'healthy', reason: '', checkedAt: null },
    site: {
      id: siteId,
      name: `站点 ${siteId}`,
      url: `https://site-${siteId}.example.test`,
      platform: 'new-api',
      status: 'active',
    },
    hasProxy: false,
    platformUserId: null,
    ...value,
  };
}

export function token(value: Partial<ManagementToken> = {}): ManagementToken {
  const id = value.id ?? 1;
  const accountId = value.accountId ?? value.account?.id ?? 1;
  return {
    id,
    accountId,
    name: `令牌 ${id}`,
    tokenGroup: null,
    tokenMasked: 'sk-abc****wxyz',
    valueStatus: 'ready',
    source: 'manual',
    enabled: true,
    isDefault: false,
    revision: 1, createdAt: null, updatedAt: null,
    accountIdentityRevision: 1,
    identityStatus: 'active',
    modelAllowlist: null,
    account: { id: accountId, identityRevision: 1, username: `user-${accountId}`, status: 'active' },
    ...value,
    site: value.site ? { id: value.site.id, name: value.site.name, platform: value.site.platform }
      : { id: 1, name: '站点 1', platform: 'new-api' },
  };
}

export function downstreamKey(value: Partial<ManagementDownstreamKey> = {}): ManagementDownstreamKey {
  const id = value.id ?? 1;
  return {
    id,
    name: `密钥 ${id}`,
    keyMasked: 'sk-abc****wxyz',
    description: null,
    groupName: null,
    tags: [],
    enabled: true,
    expiresAt: null,
    maxCost: null,
    usedCost: 0,
    maxRequests: null,
    usedRequests: 0,
    supportedModels: [],
    allowedRouteIds: [],
    siteWeightMultipliers: {},
    excludedSiteIds: [],
    excludedCredentialRefs: [],
    lastUsedAt: null,
    createdAt: null,
    updatedAt: null,
    ...value,
  };
}

export function channel(value: Partial<ManagedRouteChannel> = {}): ManagedRouteChannel {
  const id = value.id ?? 1;
  const accountId = value.accountId ?? value.account?.id ?? id;
  const siteId = value.site?.id ?? value.account?.siteId ?? id;
  return {
    id,
    routeId: 1,
    accountId,
    tokenId: null,
    oauthRouteUnitId: null,
    sourceModel: null,
    priority: 0,
    sortOrder: 0,
    weight: 10,
    enabled: true,
    manualOverride: false,
    successCount: 0,
    failCount: 0,
    totalLatencyMs: 0,
    totalCost: 0,
    lastUsedAt: null,
    lastSelectedAt: null,
    lastFailAt: null,
    consecutiveFailCount: 0,
    cooldownLevel: 0,
    cooldownUntil: null,
    account: {
      id: accountId,
      siteId,
      username: `user-${accountId}`,
      status: 'active',
      balance: null,
      oauthProvider: null,
      identityRevision: 0,
    },
    site: {
      id: siteId,
      name: `站点 ${siteId}`,
      url: `https://site-${siteId}.example.test`,
      platform: 'new-api',
      status: 'active',
    },
    token: null,
    routeUnit: null,
    ...value,
  };
}

export const routeSummary = (id: number, value: Partial<RouteSummary> = {}): RouteSummary => ({
  id,
  modelPattern: `model-${id}`,
  displayName: null,
  displayIcon: null,
  routeMode: 'pattern',
  sourceRouteIds: [],
  modelMapping: null,
  routingStrategy: 'weighted',
  enabled: true,
  channelCount: 2,
  requestCount: 0,
  enabledChannelCount: 2,
  siteNames: [],
  decisionSnapshot: null,
  decisionRefreshedAt: null,
  ...value,
});

export function route(value: Partial<ManagedRoute> = {}): ManagedRoute {
  const id = value.id ?? 1;
  return {
    id,
    modelPattern: `model-${id}`,
    displayName: null,
    displayIcon: null,
    routeMode: 'pattern',
    sourceRouteIds: [],
    modelMapping: null,
    routingStrategy: 'weighted',
    routingConfig: null,
    enabled: true,
    decisionSnapshot: null,
    decisionRefreshedAt: null,
    updatedAt: '2026-01-01 00:00:00',
    channels: [channel({ routeId: id })],
    ...value,
  };
}

export function accountBatch(ids: number[], failures: Record<number, string> = {}) {
  return makeBatchResult(ids, ids.map(id => failures[id]
    ? { id, write: 'failed', reason: failures[id], sync: 'notRequired' }
    : { id, write: 'updated', sync: 'notRequired' }));
}

export function accountHealth(row: { accountId: number; status: string; message: string; state?: string; reason?: string }) {
  const count = (value: string) => Number(row.status === value);
  return {
    summary: {
      total: 1, healthy: count('success'), unhealthy: count('failed'), degraded: 0, disabled: 0,
      unknown: count('skipped'), success: count('success'), failed: count('failed'), skipped: count('skipped'),
    },
    results: [{ siteName: '站点', username: null, state: 'unknown', ...row }],
  };
}
