import { describe, expect, it } from 'vitest';
import { connectionNamer } from '../management/connectionNames';
import { accountsOf, projectAccess, projectModels } from './useModelsResources';

describe('known model projection', () => {
  it('preserves unknown prices, disabled account identity and server route associations', () => {
    const result = projectModels({
      marketplace: {
        models: [
          {
            name: 'known-model',
            accountCount: 1,
            tokenCount: 0,
            avgLatency: null,
            successRate: null,
            description: null,
            tags: [],
            supportedEndpointTypes: [],
            pricingSources: [],
            contextLength: null,
            routeIds: [42],
            accounts: [
              {
                id: 7,
                site: 'same-name',
                siteId: 2,
                username: null,
                status: 'disabled',
                siteStatus: 'active',
                latency: null,
                balance: null,
                unitCost: null,
                tokens: [],
                available: true,
              },
            ],
          },
        ],
      },
      routes: [
        {
          id: 42,
          modelPattern: '*',
          displayName: null,
          displayIcon: null,
          routeMode: 'pattern',
          sourceRouteIds: [],
          modelMapping: null,
          routingStrategy: 'weighted',
          enabled: true,
          channelCount: 2,
          enabledChannelCount: 2,
          requestCount: 0,
          siteNames: [],
          decisionSnapshot: null,
          decisionRefreshedAt: null,
        },
      ],
    });
    expect(result.models[0]).toMatchObject({ input: null, output: null, ctx: '' });
    const nameOf = connectionNamer([{ id: 7, displayName: '备用站 #2', username: null }]);
    expect(projectAccess(result.models, accountsOf(result.models), nameOf).get('known-model')).toMatchObject({
      activeCount: 0,
      connections: [{ id: '7', name: '备用站 #2', status: 'off', balance: null }],
    });
    expect(result.routesByModelId.get('known-model')?.map((route) => route.id)).toEqual([42]);
  });
});
