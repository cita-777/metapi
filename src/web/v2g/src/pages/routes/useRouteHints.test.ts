import { expect, it } from 'vitest';
import { groupMissingTokens } from './useRouteHints';

it('按连接合并缺少令牌的模型，模型多的排在前面', () => {
  const first = { accountId: 1, username: 'user-1', siteName: '站点 1' };
  const second = { accountId: 2, username: null, siteName: '站点 2' };
  const items = groupMissingTokens({
    modelsWithoutToken: { 'model-a': [second, first], 'model-b': [first] },
    modelsMissingTokenGroups: {
      'model-b': [{ ...first, missingGroups: ['vip'] }],
      'model-c': [{ ...first, missingGroups: ['vip', 'pro'] }],
    },
  });
  expect(items).toEqual([
    { ...first, models: ['model-a', 'model-b', 'model-c'], groups: ['vip', 'pro'] },
    { ...second, models: ['model-a'], groups: [] },
  ]);
});
