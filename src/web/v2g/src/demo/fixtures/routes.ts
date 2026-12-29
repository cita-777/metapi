import type { ManagedRoute, ManagedRouteChannel, MarketplaceModel, ModelsMarketplaceResponse } from '../../../../api';
import { generatedAt, sample, siteUrl, type Scenario } from './scenarios';

export const connectionName = (id: number) => `合成连接 ${id}`;

// index 是样本序号，决定连接与站点；position 是渠道在所属路由内的次序。
export function routeChannel(
  scenario: Scenario,
  index: number,
  { id = index + 1, routeId = 1, position = index, model = sample(scenario).model } = {},
): ManagedRouteChannel {
  const accountId = index + 1;
  const item = sample(scenario, index);
  const successCount = scenario === 'ExtremeNumbers' ? 1e12 : 480;
  return {
    id, routeId, accountId, tokenId: null, oauthRouteUnitId: null,
    sourceModel: model, priority: Math.floor(position / 2), sortOrder: position,
    weight: scenario === 'ExtremeNumbers' ? 999999999 : 10, enabled: true, manualOverride: false,
    successCount, failCount: 0, totalLatencyMs: successCount * 150, totalCost: item.amount,
    lastUsedAt: generatedAt, lastSelectedAt: generatedAt, lastFailAt: null,
    consecutiveFailCount: 0, cooldownLevel: 0, cooldownUntil: null,
    account: {
      id: accountId, siteId: accountId, username: connectionName(accountId), status: 'active',
      balance: item.amount, oauthProvider: null, identityRevision: 1,
    },
    site: { id: accountId, name: item.site, url: siteUrl(scenario, index), platform: 'openai', status: 'active' },
    token: null, routeUnit: null,
  };
}

// 路由的模型与名称取自 first 号样本，members 是承载渠道的样本序号。
// Storybook 使用默认值：路由 1 带 3 个渠道，渠道 id 与连接 id 相同。
export function routeFixture(
  scenario: Scenario,
  { id = 1, first = 0, members = [first, first + 1, first + 2], channelIds = members.map(index => index + 1) }: {
    id?: number;
    first?: number;
    members?: number[];
    channelIds?: number[];
  } = {},
) {
  const item = sample(scenario, first);
  const { model } = item;
  const channels = scenario === 'Empty'
    ? []
    : members.map((index, position) => routeChannel(scenario, index, { id: channelIds[position], routeId: id, position, model }));
  const record: ManagedRoute = {
    id, modelPattern: model, displayName: item.route, displayIcon: null, routeMode: 'pattern',
    sourceRouteIds: [], modelMapping: null, routingStrategy: 'weighted', enabled: true,
    decisionSnapshot: null, decisionRefreshedAt: null, updatedAt: generatedAt, channels,
  };
  const catalogModel: MarketplaceModel = {
    name: model, routeIds: [id], accountCount: channels.length, tokenCount: 0, avgLatency: 150,
    successRate: 1, description: null, tags: [], supportedEndpointTypes: [], pricingSources: [],
    accounts: channels.map(({ account, site }) => ({
      id: account.id, siteId: site.id, site: site.name, siteStatus: 'active', platform: site.platform,
      username: account.username, status: 'active', credentialMode: 'apikey', oauthProvider: account.oauthProvider,
      available: true, latency: 150, unitCost: item.unitPrice, balance: account.balance, tokens: [],
    })),
  };
  return { model, record, catalogModel };
}

export function marketplace(models: MarketplaceModel[]): ModelsMarketplaceResponse {
  return {
    models,
    meta: {
      refreshRequested: false, refreshQueued: false, refreshReused: false,
      refreshRunning: false, refreshJobId: null, includePricing: false,
    },
  };
}
