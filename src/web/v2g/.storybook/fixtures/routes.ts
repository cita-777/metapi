import type { ManagedRoute, ManagedRouteChannel, ModelsMarketplaceResponse } from '../../../api';
import { mockRequests } from './transport';
import { generatedAt, sample, type Scenario } from './scenarios';

function channel(scenario: Scenario, index: number): ManagedRouteChannel {
  const id = index + 1;
  const item = sample(scenario, index);
  const successCount = scenario === 'ExtremeNumbers' ? 1e12 : 480;
  return {
    id, routeId: 1, accountId: id, tokenId: null, oauthRouteUnitId: null,
    sourceModel: sample(scenario).model, priority: Math.floor(index / 2), sortOrder: index,
    weight: scenario === 'ExtremeNumbers' ? 999999999 : 10, enabled: true, manualOverride: false,
    successCount, failCount: 0, totalLatencyMs: successCount * 150, totalCost: item.amount,
    lastUsedAt: generatedAt, lastSelectedAt: generatedAt, lastFailAt: null,
    consecutiveFailCount: 0, cooldownLevel: 0, cooldownUntil: null,
    account: {
      id, siteId: id, username: `合成连接 ${id}`, status: 'active',
      balance: item.amount, oauthProvider: null, identityRevision: 1,
    },
    site: { id, name: item.site, url: 'https://site.invalid', platform: 'openai', status: 'active' },
    token: null, routeUnit: null,
  };
}

export function routes(scenario: Scenario) {
  const { model, route } = sample(scenario);
  const channels = scenario === 'Empty' ? [] : [0, 1, 2].map(index => channel(scenario, index));
  const record: ManagedRoute = {
    id: 1, modelPattern: model, displayName: route, displayIcon: null, routeMode: 'pattern',
    sourceRouteIds: [], modelMapping: null, routingStrategy: 'weighted', enabled: true,
    decisionSnapshot: null, decisionRefreshedAt: null, channels,
  };
  const catalog: ModelsMarketplaceResponse = {
    models: [{
      name: model, routeIds: [1], accountCount: channels.length, tokenCount: 0, avgLatency: 150,
      successRate: 1, description: null, tags: [], supportedEndpointTypes: [], pricingSources: [],
      accounts: channels.map(({ account, site }) => ({
        id: account.id, site: site.name, username: account.username, latency: 150,
        unitCost: sample(scenario).unitPrice, balance: account.balance, tokens: [],
      })),
    }],
    meta: {
      refreshRequested: false, refreshQueued: false, refreshReused: false,
      refreshRunning: false, refreshJobId: null, includePricing: false,
    },
  };
  mockRequests({
    '/api/routes': () => [record],
    '/api/routes/defaults': () => ({ preset: 'balanced' }),
    '/api/routes/decision/route-wide/batch': () => ({ success: true, decisions: {} }),
    '/api/routes/match-models': () => ({ matches: [model] }),
    '/api/models/marketplace': () => catalog,
  }, '/api/routes', scenario, '路由详情读取失败');
}
