import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';

export type ModelProtocolCounts = Record<ConversationProtocol, {
  supported: number;
  unknown: number;
  unsupported: number;
}>;

export type ModelGroupPrice = {
  quotaType: number;
  inputPerMillion?: number;
  outputPerMillion?: number;
  cacheReadPerMillion?: number;
  cacheCreationPerMillion?: number;
  perCallInput?: number;
  perCallOutput?: number;
  perCallTotal?: number;
};

export type ModelPricingSource = {
  siteId: number;
  siteName: string;
  accountId: number;
  username: string | null;
  ownerBy: string | null;
  enableGroups: string[];
  groupPricing: Record<string, ModelGroupPrice>;
};

export type MarketplaceAccount = {
  id: number;
  site: string;
  siteId?: number;
  siteUrl?: string;
  platform?: string;
  status?: string;
  siteStatus?: string;
  credentialMode?: 'auto' | 'session' | 'apikey';
  oauthProvider?: string | null;
  username: string | null;
  latency: number | null;
  unitCost: number | null;
  balance: number | null;
  available?: boolean;
  tokens: Array<{
    id: number;
    name: string;
    isDefault: boolean;
    enabled?: boolean;
    available?: boolean;
  }>;
};

export type MarketplaceModel = {
  protocolCounts?: ModelProtocolCounts;
  name: string;
  accountCount: number;
  tokenCount: number;
  avgLatency: number | null;
  successRate: number | null;
  description: string | null;
  tags: string[];
  supportedEndpointTypes: string[];
  pricingSources: ModelPricingSource[];
  accounts: MarketplaceAccount[];
  contextLength?: number | null;
  contextSources?: Array<{ accountId: number; contextLength: number }>;
  sources?: Array<'account-discovery' | 'token-discovery' | 'manual' | 'pricing-catalog'>;
  availability?: 'connected' | 'disabled' | 'unavailable';
  routeIds?: number[];
};

export type ModelsMarketplaceResponse = {
  models: MarketplaceModel[];
  meta: {
    refreshRequested: boolean;
    refreshQueued: boolean;
    refreshReused: boolean;
    refreshRunning: boolean;
    refreshJobId: string | null;
    includePricing: boolean;
    cacheHit?: boolean;
    scope?: 'connected' | 'known';
    generatedAt?: string;
  };
};
