import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  mockRequests({
    '/api/routes': () => [record],
    '/api/routes/defaults': () => ({ preset: 'balanced' }),
    '/api/routes/decision/route-wide/batch': () => ({ success: true, decisions: {} }),
    '/api/routes/match-models': () => ({ matches: [model] }),
    '/api/models/marketplace': () => marketplace([catalogModel]),
  }, '/api/routes', scenario, '路由详情读取失败');
}
