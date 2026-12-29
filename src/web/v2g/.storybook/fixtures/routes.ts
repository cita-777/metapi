import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import { generatedAt, type Scenario } from '@/demo/fixtures/scenarios';
import { previewRoute, routeDecision } from '@/demo/fixtures/routeDecisions';
import { routePreviewPayloadSchema } from '../../../../shared/routingManagement';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  const accounts = record.channels.map(({ account, site }) => ({ ...account, site }));
  const dataset = { accounts, tokens: [], routes: [record] };
  mockRequests({
    '/api/accounts': () => ({ accounts }),
    '/api/trpc/routes.list': () => ({ result: { data: dataset.routes } }),
    '/api/trpc/routes.defaults': () => ({ result: { data: { preset: 'balanced' } } }),
    '/api/trpc/routes.decisions': () => ({ result: { data: { decisions: { [record.id]: routeDecision(record) } } } }),
    '/api/trpc/routes.preview': (_, body) => ({
      result: { data: previewRoute(dataset, routePreviewPayloadSchema.parse(body), generatedAt) },
    }),
    '/api/trpc/routes.matchModels': () => ({ result: { data: { matches: [model] } } }),
    '/api/models/marketplace': () => marketplace([catalogModel]),
  }, '/api/trpc/routes.list', scenario, '路由详情读取失败');
}
