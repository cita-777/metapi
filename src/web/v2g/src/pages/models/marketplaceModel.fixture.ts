import type { MarketplaceAccount, MarketplaceModel } from '../../../../../server/shared/modelsMarketplace';

/** 测试用的合成记录：默认由一个可用的连接提供，没有价格和路由。 */
export function marketplaceAccount(value: Partial<MarketplaceAccount> = {}): MarketplaceAccount {
  const id = value.id ?? 1;
  const siteId = value.siteId ?? id;
  return {
    id,
    site: `站点 ${siteId}`,
    siteId,
    siteUrl: `https://site-${siteId}.example.test`,
    platform: 'new-api',
    status: 'active',
    siteStatus: 'active',
    credentialMode: 'session',
    oauthProvider: null,
    username: `user-${id}`,
    latency: null,
    unitCost: null,
    balance: null,
    available: true,
    tokens: [],
    ...value,
  };
}

export function marketplaceModel(name: string, value: Partial<MarketplaceModel> = {}): MarketplaceModel {
  const accounts = value.accounts ?? [marketplaceAccount()];
  return {
    name,
    accountCount: accounts.length,
    tokenCount: accounts.reduce((sum, account) => sum + account.tokens.length, 0),
    avgLatency: null,
    successRate: null,
    description: null,
    tags: [],
    supportedEndpointTypes: [],
    pricingSources: [],
    accounts,
    contextLength: null,
    contextSources: [],
    sources: ['account-discovery'],
    availability: 'connected',
    routeIds: [],
    ...value,
  };
}

/** `/api/models/marketplace` 的返回内容。 */
export const marketplace = (models: MarketplaceModel[], refreshJobId: string | null = null) => ({
  models,
  meta: {
    refreshRequested: refreshJobId !== null,
    refreshQueued: refreshJobId !== null,
    refreshReused: false,
    refreshRunning: false,
    refreshJobId,
    includePricing: false,
  },
});
