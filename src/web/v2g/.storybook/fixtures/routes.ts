import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import { managementAccount } from '@/demo/fixtures/resources';
import { generatedAt, type Scenario } from '@/demo/fixtures/scenarios';
import { previewRoute, routeDecision } from '@/demo/fixtures/routeDecisions';
import { routePreviewPayloadSchema } from '../../../../shared/routingManagement';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  const accounts = record.channels.map(({ accountId }) => {
    const { balance, ...row } = managementAccount(scenario, accountId - 1);
    return { ...row, balanceUsd: balance, balanceUsedUsd: null, todaySpendUsd: null };
  });
  const sites = accounts.map(({ site }) => ({ ...site, oauthAccountCount: 0 }));
  const dataset = { accounts, tokens: [], routes: [record] };
  mockRequests({
    '/api/accounts': () => ({ generatedAt, accounts, sites }),
    '/api/trpc/routes.list': () => ({ result: { data: dataset.routes } }),
    '/api/trpc/routes.defaults': () => ({ result: { data: { preset: 'balanced' } } }),
    '/api/trpc/routes.decisions': () => ({ result: { data: { decisions: { [record.id]: routeDecision(record) } } } }),
    '/api/trpc/routes.preview': (_, body) => ({
      result: { data: previewRoute(dataset, routePreviewPayloadSchema.parse(body), generatedAt) },
    }),
    '/api/trpc/routes.matchModels': () => ({ result: { data: { matches: [model] } } }),
    '/api/trpc/catalog.models': () => ({ result: { data: marketplace([catalogModel]) } }),
    '/api/trpc/catalog.candidates': () => ({
      result: { data: { models: {}, modelsWithoutToken: {}, modelsMissingTokenGroups: {} } },
    }),
  }, '/api/trpc/routes.list', scenario, '路由详情读取失败');
}
