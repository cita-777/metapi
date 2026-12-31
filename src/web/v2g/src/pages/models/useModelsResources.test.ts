import { expect, it } from 'vitest';
import { routeSummary } from '@/testing/records';
import { connectionNamer } from '../management/connectionNames';
import { marketplace, marketplaceAccount, marketplaceModel } from './marketplaceModel.fixture';
import { accountsOf, projectAccess, projectModels } from './useModelsResources';

it('保留缺失的价格和上下文，停用的连接仍能用编号区分', () => {
  const account = marketplaceAccount({ id: 7, username: null, status: 'disabled', balance: null });
  const result = projectModels({
    marketplace: marketplace([marketplaceModel('known-model', { accounts: [account] })]),
    routes: [],
  });
  expect(result.models[0]).toMatchObject({ input: null, output: null, detail: { contextLength: null } });
  const nameOf = connectionNamer([{ id: 7, displayName: '备用站 #2', username: null }]);
  expect(projectAccess(result.models, accountsOf(result.models), nameOf).get('known-model')).toMatchObject({
    activeCount: 0,
    connections: [{ id: '7', name: '备用站 #2', status: 'disabled', balance: null }],
  });
});

it('只采用服务端关联，按路由列表顺序展示，忽略重复和缺失的编号', () => {
  const result = projectModels({
    marketplace: marketplace([
      marketplaceModel('a', { routeIds: [3, 1, 3, 99] }),
      marketplaceModel('b', { routeIds: [1] }),
      marketplaceModel('c', { routeIds: undefined }),
    ]),
    routes: [routeSummary(1), routeSummary(2, { modelPattern: '*' }), routeSummary(3)],
  });
  expect(result.routesByModelId.get('a')?.map(route => route.id)).toEqual([1, 3]);
  expect(result.routesByModelId.get('b')?.map(route => route.id)).toEqual([1]);
  expect(result.routesByModelId.get('c')).toEqual([]);
});
