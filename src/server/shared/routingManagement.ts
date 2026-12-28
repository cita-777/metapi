import type { RouteDefaults } from '../../shared/routeDefaults.js';
import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';

export type RoutingStrategy = 'weighted' | 'round_robin' | 'stable_first';
export type RoutingPreset = RouteDefaults['preset'];
export type RoutingWeights = {
  baseWeightFactor: number;
  valueScoreFactor: number;
  costWeight: number;
  balanceWeight: number;
  usageWeight: number;
};
export type RouteRoutingConfig = { version: 1; preset: 'cost'; weights: RoutingWeights };
export type RouteSummary = {
  id: number;
  modelPattern: string;
  displayName: string | null;
  displayIcon: string | null;
  routeMode: 'pattern' | 'explicit_group';
  sourceRouteIds: number[];
  modelMapping: string | null;
  routingStrategy: RoutingStrategy;
  routingConfig?: string | null;
  enabled: boolean | null;
  channelCount: number;
  requestCount: number;
  enabledChannelCount: number;
  siteNames: string[];
  decisionSnapshot: unknown;
  decisionRefreshedAt: string | null;
};

export type ManagedRouteChannel = {
  id: number;
  routeId: number;
  accountId: number;
  tokenId: number | null;
  oauthRouteUnitId: number | null;
  sourceModel: string | null;
  priority: number | null;
  sortOrder: number;
  weight: number | null;
  enabled: boolean | null;
  manualOverride: boolean | null;
  successCount: number | null;
  failCount: number | null;
  totalLatencyMs: number | null;
  totalCost: number | null;
  lastUsedAt: string | null;
  lastSelectedAt: string | null;
  lastFailAt: string | null;
  consecutiveFailCount: number;
  cooldownLevel: number;
  cooldownUntil: string | null;
  account: {
    id: number;
    siteId: number;
    username: string | null;
    status: string | null;
    balance: number | null;
    oauthProvider: string | null;
    identityRevision: number;
  };
  site: { id: number; name: string; url: string; platform: string; status: string };
  token: {
    id: number;
    name: string;
    accountId: number;
    enabled: boolean | null;
    isDefault: boolean | null;
  } | null;
  routeUnit: {
    id: number;
    name: string;
    strategy: string;
    memberCount: number;
    members: Array<{ accountId: number; username: string | null; siteName: string }>;
  } | null;
};
export type ManagedRoute = Omit<
  RouteSummary,
  'channelCount' | 'requestCount' | 'enabledChannelCount' | 'siteNames'
> & { channels: ManagedRouteChannel[] };
export type RouteWritePayload = {
  modelPattern?: string;
  displayName?: string | null;
  displayIcon?: string | null;
  modelMapping?: string | null;
  routeMode?: 'pattern' | 'explicit_group';
  sourceRouteIds?: number[];
  routingStrategy?: RoutingStrategy;
  routingPreset?: RoutingPreset;
  enabled?: boolean;
};
export type RouteDraftPreview = {
  route: RouteWritePayload & {
    id?: number;
    modelPattern: string;
    enabled: boolean;
    channels: Array<{
      id: number | string;
      accountId: number;
      tokenId: number | null;
      oauthRouteUnitId?: number | null;
      sourceModel: string | null;
      priority: number;
      sortOrder?: number;
      weight: number;
      enabled: boolean;
    }>;
  };
  model: string;
  protocol?: ConversationProtocol;
  iterations: number;
  seed?: number;
};
